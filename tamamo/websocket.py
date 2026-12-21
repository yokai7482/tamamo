"""WebSocket (RFC 6455, permessage-deflate RFC 7692) with the session's fingerprint.

``Session.ws_connect`` / ``AsyncSession.ws_connect`` open the connection as the
session's browser opens it: a new connection of the session (its proxy, ClientHello,
TLS session cache, certificate pins and cookie jar) with ALPN http/1.1 only (Chromium,
Safari, okhttp), or (Firefox) with the profile's ALPN, again with http/1.1 only and
without compress_certificate when the server selects HTTP/2. Chrome and Firefox open a
wss:// WebSocket over HTTP/2 instead (RFC 8441) when the server allows it on its
HTTP/2 connection: Chrome on one the session already has, Firefox also on the one it
opens (native/websocket_h2.go). The handshake carries the browser's headers in its
order (native/websocket.go writes them); the frames are built and parsed here, the
native side moves the bytes.
"""
from __future__ import annotations

import asyncio
import base64
import ctypes
import hashlib
import json
import os
import threading
import time
import weakref
import zlib
from typing import TYPE_CHECKING, Any, AsyncIterator, Iterator, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit

from . import (ConnectionClosed, InvalidRequestError, ReadTimeout, RequestError, Response,
               WriteTimeout, _ProfileValue, _browserUrl, _closeNative, _decodeNative, _errorFromResult,
               _native, _parseResponse, _RequestHandle, _safeUrl, _timeoutConfig,
               _urlProblem, _applyJarDelta, _buildPayload, _native_identifier, _cookiesFor, _stdlibJar,
               CookieJar, Headers, TimeoutConfig, default_headers)

if TYPE_CHECKING:
    from . import _Core

__all__ = ["WebSocket", "AsyncWebSocket", "WebSocketError", "WebSocketHandshakeError", "WebSocketClosed"]

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_TEXT, _BINARY, _CLOSE, _PING, _PONG, _CONTINUATION = 1, 2, 8, 9, 10, 0
_NORMAL_CLOSE = (1000, 1001, 1005)  # iteration ends without an error on these


class WebSocketError(RequestError):
    """A WebSocket failed: the server broke the protocol, or a message was too large."""


class WebSocketHandshakeError(WebSocketError):
    """The server did not accept the WebSocket: ``response`` is its answer (status,
    headers, body), as a browser's handshake fails on anything but a valid 101 (over
    HTTP/2, a valid 200)."""
    response: Response | None = None


class WebSocketClosed(WebSocketError, ConnectionClosed):
    """The WebSocket is closed: ``code`` and ``reason`` of the close (1006 when the
    connection ended without a close frame)."""
    code: int = 1006
    reason: str = ""


def _closedError(code: int, reason: str, url: str | None) -> WebSocketClosed:
    text = f"WebSocket closed with code {code}" + (f" ({reason})" if reason else "")
    error = WebSocketClosed(text, kind="websocket_closed", stage="websocket", url=url)
    error.code, error.reason = code, reason
    return error


# ---------------------------------------------------------------------------
# handshake headers, per browser family
# ---------------------------------------------------------------------------

_WRITE_CHUNK = 1 << 20  # bytes per native write
_CLOSE_WAIT = 1.0  # seconds a close frame of the reading side waits for a send in progress


def _family(core: "_Core") -> str:
    if core.header_style in ("okhttp", "urlconnection"): return "okhttp"
    if core.custom is not None: return "chrome"
    identifier = core.client_identifier
    if identifier.startswith("safari_") or (core.client_os == "ios" and identifier.startswith(("chrome_", "firefox_"))):
        return "safari"  # Chrome and Firefox on iOS are WebKit
    if identifier.startswith("firefox_"): return "firefox"
    return "chrome"


# the request head of each family; None: the value from the session / request headers
# (left out when they have none), "" for Host and Cookie: filled natively (the URL's
# host; the jar's cookies, left out when none). Captured: Chrome 160 and Firefox 162
# on loopback; okhttp from its source (RealWebSocket, BridgeInterceptor);
# Safari from public logs of WebKit's NSURLSession handshake, not captured.
_TEMPLATES: dict[str, list[tuple[str, str | None]]] = {
    "chrome": [("Host", ""), ("Connection", "Upgrade"), ("Pragma", "no-cache"), ("Cache-Control", "no-cache"),
               ("User-Agent", None), ("Upgrade", "websocket"), ("Origin", "origin"), ("Sec-WebSocket-Version", "13"),
               ("Accept-Encoding", None), ("Accept-Language", None), ("Cookie", ""), ("Sec-WebSocket-Key", "key"),
               ("Sec-WebSocket-Extensions", "ext"), ("Sec-WebSocket-Protocol", "protocols")],
    "firefox": [("Host", ""), ("User-Agent", None), ("Accept", "*/*"), ("Accept-Language", None),
                ("Accept-Encoding", None), ("Sec-WebSocket-Version", "13"), ("Origin", "origin"),
                ("Sec-WebSocket-Protocol", "protocols"), ("Sec-WebSocket-Extensions", "ext"),
                ("Sec-WebSocket-Key", "key"), ("Connection", "Upgrade"), ("Cookie", ""), ("Sec-Fetch-Dest", "empty"),
                ("Sec-Fetch-Mode", "websocket"), ("Sec-Fetch-Site", "site"), ("Pragma", "no-cache"),
                ("Cache-Control", "no-cache"), ("Upgrade", "websocket")],
    "safari": [("Host", ""), ("Sec-WebSocket-Version", "13"), ("Upgrade", "websocket"), ("Sec-WebSocket-Key", "key"),
               ("Accept-Encoding", None), ("Origin", "origin"), ("Pragma", "no-cache"), ("Cache-Control", "no-cache"),
               ("Sec-WebSocket-Extensions", "ext"), ("Sec-WebSocket-Protocol", "protocols"), ("Connection", "Upgrade"),
               ("Cookie", ""), ("Accept-Language", None), ("User-Agent", None)],
    # the caller's headers come first (okhttp's Request.Builder), then RealWebSocket's
    # and BridgeInterceptor's
    "okhttp": [("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Key", "key"),
               ("Sec-WebSocket-Version", "13"), ("Sec-WebSocket-Extensions", "ext"), ("Host", ""),
               ("Accept-Encoding", "gzip"), ("Cookie", ""), ("User-Agent", "okhttp/4.12.0")],
}
# the offer of permessage-deflate
_OFFERS = {"chrome": "permessage-deflate; client_max_window_bits", "firefox": "permessage-deflate",
           "safari": "permessage-deflate", "okhttp": "permessage-deflate"}


def _origin(url: str) -> str:
    parts = urlsplit(url)
    scheme = {"wss": "https", "ws": "http"}.get(parts.scheme.lower(), parts.scheme.lower())
    host = parts.hostname or ""
    if ":" in host: host = f"[{host}]"
    default = {"https": 443, "http": 80}.get(scheme)
    port = f":{parts.port}" if parts.port and parts.port != default else ""
    return f"{scheme}://{host}{port}"


def _site(origin: str | None, url: str) -> str:
    """Sec-Fetch-Site of the handshake: the page at ``origin`` opens ``url``. Same site
    compares the last two labels of the hosts (no public suffix list)."""
    if not origin: return "none"
    if origin == _origin(url): return "same-origin"
    a, b = urlsplit(origin), urlsplit(_origin(url))
    if a.scheme != b.scheme: return "cross-site"
    hostA, hostB = (a.hostname or "").rstrip("."), (b.hostname or "").rstrip(".")
    if hostA == hostB: return "same-site"
    if ":" in hostA or hostA.replace(".", "").isdigit() or "." not in hostA: return "cross-site"
    return "same-site" if hostA.split(".")[-2:] == hostB.split(".")[-2:] else "cross-site"


_DEFAULT: Any = object()


def _handshakeHeaders(core: "_Core", url: str, headers: Any, key: str, subprotocols: Sequence[str],
                      origin: Any, compression: bool) -> list[list[str]]:
    family = _family(core)
    merged = Headers(core.headers)
    if headers: merged.update(headers)
    removed = {name.lower() for name, value in merged.items() if value is None}
    # the profile's default headers (as the session started with them) are not the caller's
    defaults = {k.lower(): v for k, v in default_headers(core.client_identifier, core.client_os,
                                                         core.header_style).items()}
    def mine(name: str, value: Any) -> bool:
        return value is not None and not isinstance(value, _ProfileValue) and defaults.get(name.lower()) != value
    own = {name.lower(): value for name, value in merged.items() if mine(name, value)}
    if origin is _DEFAULT: origin = None if family == "okhttp" else _origin(url)
    values = {"origin": origin, "key": key, "ext": _OFFERS[family] if compression else None,
              "protocols": ", ".join(subprotocols) if subprotocols else None,
              "site": _site(origin, url)}
    out: list[list[str]] = []
    templated = set()
    for name, value in _TEMPLATES[family]:
        lower = name.lower()
        templated.add(lower)
        if lower in removed: continue
        if lower in ("host", "cookie"):
            if lower in own: out.append([name, str(own[lower])])  # Host / Cookie set by the caller
            else: out.append([name, ""])
            continue
        if lower in own and lower not in ("sec-websocket-key", "sec-websocket-version", "upgrade", "connection"):
            out.append([name, str(own[lower])])
        elif value is None:
            current = merged.get(name)
            if current is not None: out.append([name, str(current)])
        elif value in values:
            if values[value] is not None: out.append([name, str(values[value])])
        else:
            out.append([name, value])
    # the caller's other headers (Authorization, ...): after the browser's, first in okhttp;
    # the profile's other request headers (sec-ch-ua, Accept, ...) a browser does not send here
    extra = [[name, str(value)] for name, value in merged.items() if mine(name, value) and name.lower() not in templated]
    if family == "okhttp" and origin: extra.insert(0, ["Origin", origin])
    for name, value in out + extra:
        if any(ch in name + value for ch in "\r\n\x00"):
            raise InvalidRequestError(f"invalid header {name!r}: control characters", kind="invalid_request",
                                      method="GET", url=_safeUrl(url))
    return extra + out if family == "okhttp" else out + extra


# ---------------------------------------------------------------------------
# permessage-deflate
# ---------------------------------------------------------------------------

class _Deflate:
    """permessage-deflate as negotiated (RFC 7692 7.1): context takeover unless a
    *_no_context_takeover parameter says otherwise."""

    def __init__(self, params: dict[str, str | None]) -> None:
        self.clientReset = "client_no_context_takeover" in params
        self.serverReset = "server_no_context_takeover" in params
        bits = params.get("client_max_window_bits")
        # zlib's raw deflate has no 8-bit window: 9 (still within what the server allows)
        self.clientBits = max(9, int(bits)) if bits else 15
        self._compress = self._newCompress()
        self._decompress = zlib.decompressobj(-15)

    def _newCompress(self) -> Any:
        return zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -self.clientBits)

    def compress(self, data: bytes) -> bytes:
        if self.clientReset: self._compress = self._newCompress()
        out = self._compress.compress(data) + self._compress.flush(zlib.Z_SYNC_FLUSH)
        return out[:-4] if out.endswith(b"\x00\x00\xff\xff") else out

    def decompress(self, data: bytes, limit: int | None) -> bytes:
        if self.serverReset: self._decompress = zlib.decompressobj(-15)
        out = self._decompress.decompress(data + b"\x00\x00\xff\xff", (limit + 1) if limit else 0)
        if limit and (len(out) > limit or self._decompress.unconsumed_tail):
            raise OverflowError
        return out


def _parseExtensions(value: str) -> list[tuple[str, dict[str, str | None]]]:
    out = []
    for item in value.split(","):
        parts = [p.strip() for p in item.split(";") if p.strip()]
        if not parts: continue
        params: dict[str, str | None] = {}
        for param in parts[1:]:
            name, eq, val = param.partition("=")
            name = name.strip().lower()
            if name in params: raise ValueError(f"a parameter given twice in {value!r}")  # RFC 7692 7
            params[name] = val.strip().strip('"') if eq else None
        out.append((parts[0].lower(), params))
    return out


def _negotiated(value: str | None, offered: str | None) -> _Deflate | None:
    """The deflate of the server's Sec-WebSocket-Extensions, or None; ValueError for an
    answer a browser fails the connection on."""
    if not value: return None
    extensions = _parseExtensions(value)
    if len(extensions) != 1 or extensions[0][0] != "permessage-deflate" or not offered:
        raise ValueError(f"the server selected extensions that were not offered: {value!r}")
    params = extensions[0][1]
    for name, val in params.items():
        if name in ("server_no_context_takeover", "client_no_context_takeover"):
            if val is not None: raise ValueError(f"invalid {name} in {value!r}")
        elif name in ("server_max_window_bits", "client_max_window_bits"):
            if name == "client_max_window_bits" and "client_max_window_bits" not in offered:
                raise ValueError(f"client_max_window_bits was not offered: {value!r}")
            if val is None or not val.isdigit() or not 8 <= int(val) <= 15:
                raise ValueError(f"invalid {name} in {value!r}")
        else:
            raise ValueError(f"unknown permessage-deflate parameter {name!r}")
    return _Deflate(params)


# ---------------------------------------------------------------------------
# native handle
# ---------------------------------------------------------------------------

def _closeWsNative(wsId: str) -> None:
    from . import _library
    if _library is None: return
    try: _library.tamamo_ws_close(wsId.encode())
    except Exception: pass  # interpreter shutdown / library already gone


def _setupNative() -> ctypes.CDLL:
    lib = _native()
    if not hasattr(lib, "tamamo_ws_connect"):
        from . import TLSClientError, _libraryPath
        raise TLSClientError(f"the native library {_libraryPath()} is older than this package (it has no WebSocket); "
                             "rebuild native/")
    if lib.tamamo_ws_connect.restype is not ctypes.c_void_p:
        lib.tamamo_ws_connect.argtypes = [ctypes.c_char_p]; lib.tamamo_ws_connect.restype = ctypes.c_void_p
        lib.tamamo_ws_read.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
        lib.tamamo_ws_read.restype = ctypes.c_void_p
        lib.tamamo_ws_write.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
        lib.tamamo_ws_write.restype = ctypes.c_void_p
        lib.tamamo_ws_close.argtypes = [ctypes.c_char_p]; lib.tamamo_ws_close.restype = None
    return lib


class _NativeWs:
    """The native connection of a WebSocket; closed exactly once (also on GC and when its
    session closes: the session keeps it with its response streams)."""
    __slots__ = ("ws_id", "_finalizer", "__weakref__")

    def __init__(self, wsId: str) -> None:
        self.ws_id = wsId
        self._finalizer = weakref.finalize(self, _closeWsNative, wsId)

    @property
    def closed(self) -> bool: return not self._finalizer.alive

    def close(self) -> None: self._finalizer()


# ---------------------------------------------------------------------------
# handshake
# ---------------------------------------------------------------------------

def _httpUrl(url: str) -> str:
    parts = urlsplit(url)
    scheme = {"ws": "http", "wss": "https"}.get(parts.scheme.lower(), parts.scheme)
    return urlunsplit((scheme, *parts[1:]))


def _connect(core: "_Core", url: str, *, headers: Any = None, cookies: Any = None, params: Any = None,
             subprotocols: Sequence[str] = (), origin: Any = _DEFAULT, compression: bool = True,
             timeout: Any = None, proxy: str | None = None, max_message_size: int | None = 64 << 20,
             _handle: _RequestHandle | None = None, _flags: dict[str, bool] | None = None) -> "WebSocket":
    core._checkOpen()
    if not isinstance(url, str) or urlsplit(url).scheme.lower() not in ("ws", "wss", "http", "https"):
        raise InvalidRequestError(f"a WebSocket URL is ws:// or wss://: {url!r}", kind="invalid_request",
                                  method="GET", url=_safeUrl(url) if isinstance(url, str) else None)
    httpUrl = _browserUrl(_httpUrl(url))
    problem = _urlProblem(httpUrl)
    if problem:
        raise InvalidRequestError(problem, kind="invalid_request", stage="request", method="GET", url=_safeUrl(url))
    if isinstance(subprotocols, str): subprotocols = [subprotocols]
    subprotocols = [str(p) for p in subprotocols]
    handle = _handle or _RequestHandle()
    timeouts = _timeoutConfig(timeout) if timeout is not None else core.timeout
    requestProxy, _source = core._route(httpUrl, proxy)
    key = base64.b64encode(os.urandom(16)).decode()
    wsHeaders = _handshakeHeaders(core, httpUrl, headers, key, subprotocols, origin, compression)
    explicitCookies: dict[str, str] = {}
    if cookies:
        if isinstance(cookies, CookieJar): explicitCookies = cookies.to_dict(url=httpUrl)
        elif isinstance(cookies, Mapping) and _stdlibJar(cookies) is None:
            explicitCookies = {str(k): str(v) for k, v in cookies.items()}
        else: explicitCookies = _cookiesFor(cookies, httpUrl)
    flags = _flags if _flags is not None else core._flags(proxy, httpUrl)
    payload = _buildPayload(core._sessionIdFor(requestProxy), method="GET", url=httpUrl, params=params,
                            headers=Headers(), header_order=None, body=None, byteRequest=False,
                            cookies=explicitCookies, flags=flags, timeouts=timeouts, proxy=requestProxy,
                            allow_redirects=False, host_override=None,
                            identifier=_native_identifier(core.client_identifier, core.client_os),
                            random_tls_extension_order=core.random_tls_extension_order,
                            verify=core._verifyOn, ca_id=core._caId,
                            disable_session_tickets=core.disable_session_tickets,
                            tls_resumption=core.tls_resumption, server_name_overwrite=core.server_name_overwrite,
                            local_address=core.local_address, custom=core.custom, request_header_order=None,
                            udp_proxy=core.udp_proxy, header_style=core.header_style, keep_alpn=core.keep_alpn)
    if core._certId is not None: payload["certId"] = core._certId
    core._withConnectOptions(payload)
    if requestProxy and requestProxy.lower().startswith(("http://", "https://")):
        payload["proxyAuth"] = core.proxy_auth
        payload["proxyVerify"] = core._verifyOn if core._proxyVerify is None else core._proxyVerify
        proxyCaId = core._caId if core._proxyVerify is None else core._proxyCaId
        if proxyCaId is not None: payload["proxyCaId"] = proxyCaId
        if core._proxyCertId is not None: payload["proxyCertId"] = core._proxyCertId
        agent = next((v for k, v in wsHeaders if k.lower() == "user-agent"), None)
        if agent: payload["proxyUserAgent"] = agent
    payload["requestId"] = handle.id
    payload["wsHeaders"] = wsHeaders
    family = _family(core)
    payload["wsAlpn"] = "firefox" if family == "firefox" else "h1"
    if family in ("chrome", "firefox"):
        payload["wsH2"] = family  # wss:// without force_http1 (native/websocket.go)
    payload["jar"] = core.cookies._snapshot()
    lib = _setupNative()
    with core._state: core._inflight[handle.id] = handle
    try:
        start = time.perf_counter()
        result = _decodeNative(lib, lib.tamamo_ws_connect(json.dumps(payload, separators=(",", ":")).encode()))
        elapsed = time.perf_counter() - start
    finally:
        with core._state:
            core._inflight.pop(handle.id, None)
            core._state.notify_all()
            live = set() if core._closed else {core._sessionId, *core._proxySessions}
        if payload["sessionId"] not in live: _closeNative(payload["sessionId"])
    if not result.get("status"):
        raise _errorFromResult(result, "GET", url)
    wsId = result.get("wsId")
    native = _NativeWs(wsId) if wsId else None
    if not handle.complete():
        if native is not None: native.close()
        from . import RequestCancelled
        raise RequestCancelled("request cancelled", kind="cancelled", method="GET", url=_safeUrl(url),
                               request_id=handle.id)
    _applyJarDelta(core.cookies, result.get("jarDelta"))
    response = _parseResponse(result, url, elapsed)
    response.connection_info = result.get("connectionInfo")
    response.request_id = handle.id
    response._method = "GET"
    # RFC 8441: an extended CONNECT, answered with 200 and without Upgrade, Connection
    # and Sec-WebSocket-Accept; the request's fields are the HTTP/2 ones that went out,
    # or the head's without the caller's Proxy-Authorization, which the native side
    # drops (wsCheckedHeaders)
    h2 = result.get("usedProtocol") == "HTTP/2.0"
    if h2: sent = result.get("requestHeaders") or []
    else: sent = [h for h in wsHeaders if h[0].lower() != "proxy-authorization"]
    response._request = {"method": "CONNECT" if h2 else "GET", "url": result.get("target", url),
                         "headers": [tuple(h) for h in sent], "body": None}

    def refuse(message: str) -> WebSocketHandshakeError:
        if native is not None: native.close()
        error = WebSocketHandshakeError(f"{message} [GET {_safeUrl(url)}]", kind="websocket_handshake",
                                        stage="websocket", method="GET", url=_safeUrl(url),
                                        request_id=handle.id)
        error.response = response
        return error

    if response.status_code != (200 if h2 else 101) or native is None:
        raise refuse(f"the server answered the WebSocket handshake with {response.status_code}")
    def header(name: str) -> str | None:
        values = next((v for k, v in response.headers.items() if k.lower() == name), None)
        return ", ".join(values) if values else None

    if not h2:
        if (header("upgrade") or "").lower() != "websocket":
            raise refuse(f"Upgrade: {header('upgrade')!r} instead of websocket")
        if "upgrade" not in [t.strip().lower() for t in (header("connection") or "").split(",")]:
            raise refuse(f"Connection: {header('connection')!r} without upgrade")
        accept = base64.b64encode(hashlib.sha1((key + _GUID).encode()).digest()).decode()
        if header("sec-websocket-accept") != accept:
            raise refuse("Sec-WebSocket-Accept does not match the key")
    protocol = header("sec-websocket-protocol") or None
    if protocol is not None and protocol not in subprotocols:
        raise refuse(f"the server selected the subprotocol {protocol!r}, which was not offered")
    offered = next((v for k, v in wsHeaders if k.lower() == "sec-websocket-extensions"), None)
    try: deflate = _negotiated(header("sec-websocket-extensions"), offered)
    except ValueError as exc: raise refuse(str(exc)) from None
    ws = WebSocket(native, url, response, protocol, deflate, max_message_size, timeouts)
    core._streams.add(native)
    return ws


# ---------------------------------------------------------------------------
# the connection
# ---------------------------------------------------------------------------

def _mask(data: bytes, key: bytes) -> bytes:
    n = len(data)
    if not n: return b""
    stream = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(n, "little")


def _frame(opcode: int, payload: bytes, rsv1: bool = False) -> bytes:
    n = len(payload)
    head = bytearray([0x80 | (0x40 if rsv1 else 0) | opcode])
    if n < 126: head.append(0x80 | n)
    elif n < 1 << 16: head += bytes([0x80 | 126]) + n.to_bytes(2, "big")
    else: head += bytes([0x80 | 127]) + n.to_bytes(8, "big")
    key = os.urandom(4)
    return bytes(head) + key + _mask(payload, key)


class WebSocket:
    """An open WebSocket (blocking). ``recv()`` returns the next message (``str`` for
    text, ``bytes`` for binary); pings are answered, a close from the server is echoed and
    ends the connection (:class:`WebSocketClosed`). Iteration yields messages until a
    normal close. Thread-safe: one thread may receive while others send.

    ``response`` is the handshake's 101, or 200 over HTTP/2 (headers, cookies,
    ``connection_info``; ``http_version`` tells which),
    ``subprotocol`` the protocol the server selected (or None), ``extensions`` the
    negotiated Sec-WebSocket-Extensions."""

    def __init__(self, native: _NativeWs, url: str, response: Response, subprotocol: str | None,
                 deflate: _Deflate | None, maxMessageSize: int | None, timeouts: TimeoutConfig) -> None:
        self.url = url
        self.response = response
        self.subprotocol = subprotocol
        self.extensions = next((", ".join(v) for k, v in response.headers.items()
                                if k.lower() == "sec-websocket-extensions"), None)
        self.close_code: int | None = None
        self.close_reason: str = ""
        self._native = native
        self._deflate = deflate
        self._max = maxMessageSize
        # a write waits at most the write timeout, else the total one (a server that stops
        # reading would hold send() and close() for good)
        limit = timeouts.write or timeouts.total
        self._writeMs = max(1, int(limit * 1000)) if limit else -1
        self._rbuf = bytearray()
        self._rlock = threading.RLock()  # one reader at a time (recv, close)
        self._wlock = threading.RLock()  # whole frames, in the compressor's order
        self._parts: list[bytes] = []
        self._partsOpcode = 0
        self._partsDeflated = False
        self._partsSize = 0
        self._closeSent = False
        self._closedEvent = threading.Event()

    # -- state --------------------------------------------------------------
    @property
    def closed(self) -> bool: return self._closedEvent.is_set()

    def _finish(self, code: int, reason: str) -> None:
        if self.close_code is None: self.close_code, self.close_reason = code, reason
        self._closedEvent.set()
        self._native.close()

    def _closedNow(self) -> WebSocketClosed:
        return _closedError(self.close_code or 1006, self.close_reason, _safeUrl(self.url))

    def _fail(self, code: int, message: str) -> WebSocketError:
        """A protocol error of the server: close with ``code`` (as a browser fails the
        connection) and the error to raise."""
        try: self._sendClose(code, "", _CLOSE_WAIT)  # a send that holds the connection: it ends
        except Exception: pass
        self._finish(code, message)
        return WebSocketError(f"{message} [{_safeUrl(self.url)}]", kind="websocket_protocol", stage="websocket",
                              url=_safeUrl(self.url))

    # -- writing ------------------------------------------------------------
    def _write(self, data: bytes, deadline: float | None = None) -> None:
        """data, whole; deadline (time.monotonic()): a close frame's, sooner than the
        write timeout when the close waits less."""
        lib = _setupNative()
        with self._wlock:
            if self._native.closed: raise self._closedNow()
            at = 0
            while at < len(data):
                chunk = data[at:at + _WRITE_CHUNK] if at or len(data) > _WRITE_CHUNK else data
                limitMs = self._writeMs
                if deadline is not None:
                    left = max(1, int((deadline - time.monotonic()) * 1000))
                    limitMs = left if limitMs < 0 else min(limitMs, left)
                result = _decodeNative(lib, lib.tamamo_ws_write(self._native.ws_id.encode(), chunk,
                                                                len(chunk), limitMs))
                at += int(result.get("n") or 0)
                if "error" in result or result.get("eof") or result.get("closed"):
                    self._finish(1006, "")
                    raise self._closedNow()
                if result.get("timeout"):
                    self._finish(1006, "")  # a frame went out in part: the connection cannot go on
                    raise WriteTimeout(f"WebSocket write timed out [{_safeUrl(self.url)}]", kind="write_timeout",
                                       stage="websocket", url=_safeUrl(self.url))

    def send(self, message: str | bytes | bytearray | memoryview) -> None:
        """Send a text (``str``) or binary message, compressed when permessage-deflate was
        negotiated (as browsers send every message)."""
        if isinstance(message, str): opcode, data = _TEXT, message.encode("utf-8")
        elif isinstance(message, (bytes, bytearray, memoryview)): opcode, data = _BINARY, bytes(message)
        else: raise TypeError(f"a WebSocket message is str or bytes, not {type(message).__name__}")
        with self._wlock:  # nothing after the close frame; compressed in the order sent
            if self._closeSent or self.closed: raise self._closedNow()
            if self._deflate is not None: self._write(_frame(opcode, self._deflate.compress(data), rsv1=True))
            else: self._write(_frame(opcode, data))

    def ping(self, data: bytes = b"") -> None:
        if len(data) > 125: raise ValueError("a ping carries at most 125 bytes")
        with self._wlock:
            if self._closeSent or self.closed: raise self._closedNow()
            self._write(_frame(_PING, bytes(data)))

    def _sendClose(self, code: int | None, reason: str, wait: float) -> bool:
        """The close frame; wait: at most that long for a send in progress. False: the
        send still holds the connection (the caller ends it)."""
        deadline = time.monotonic() + max(0.0, wait)
        if not self._wlock.acquire(timeout=max(0.0, wait)): return False
        try:
            if self._closeSent or self._native.closed: return True
            self._closeSent = True
            payload = b"" if code is None else code.to_bytes(2, "big") + reason.encode("utf-8")
            self._write(_frame(_CLOSE, payload), deadline)  # within the close's wait, not the write timeout
        finally: self._wlock.release()
        return True

    # -- reading ------------------------------------------------------------
    def _fill(self, deadline: float | None) -> None:
        """Read what the connection has into the buffer; ReadTimeout past ``deadline``.
        The native read waits at most a second at a time: Ctrl+C and a close from another
        thread get through."""
        lib = _setupNative()
        size = 64 << 10
        buffer = ctypes.create_string_buffer(size)
        while True:
            if self._native.closed:
                self._finish(1006, "")  # closed here, or with its session
                raise self._closedNow()
            wait = 1000 if deadline is None else max(1, min(1000, int((deadline - time.monotonic()) * 1000)))
            result = _decodeNative(lib, lib.tamamo_ws_read(self._native.ws_id.encode(), buffer, size, wait))
            n = int(result.get("n") or 0)
            if n:
                self._rbuf += ctypes.string_at(buffer, n)
                return
            if result.get("timeout"):
                if deadline is not None and time.monotonic() >= deadline:
                    raise ReadTimeout(f"no WebSocket message within the timeout [{_safeUrl(self.url)}]",
                                      kind="read_timeout", stage="websocket", url=_safeUrl(self.url))
                continue
            if result.get("closed"):
                self._finish(1006, "")
                raise self._closedNow()
            # the server ended the connection without a close frame (eof) or it broke
            self._finish(1006, str(result.get("error") or ""))
            raise self._closedNow()

    def _nextFrame(self, deadline: float | None) -> tuple[bool, int, int, bytes]:
        while True:
            buf = self._rbuf
            if len(buf) >= 2:
                b0, b1 = buf[0], buf[1]
                if b1 & 0x80: raise self._fail(1002, "the server sent a masked frame")
                n, at = b1 & 0x7F, 2
                if n == 126:
                    if len(buf) < 4: n = -1
                    else: n, at = int.from_bytes(buf[2:4], "big"), 4
                elif n == 127:
                    if len(buf) < 10: n = -1
                    else: n, at = int.from_bytes(buf[2:10], "big"), 10
                if n >= 0:
                    if self._max is not None and n > self._max + 1024:
                        raise self._fail(1009, f"a frame of {n} bytes is larger than max_message_size")
                    if len(buf) >= at + n:
                        payload = bytes(buf[at:at + n])
                        del buf[:at + n]
                        return bool(b0 & 0x80), (b0 >> 4) & 0x7, b0 & 0x0F, payload
            self._fill(deadline)

    def _control(self, opcode: int, payload: bytes) -> None:
        if opcode == _PING:
            try: self._write(_frame(_PONG, payload))
            except WebSocketClosed: pass
        elif opcode == _CLOSE:
            code, reason = 1005, ""
            if len(payload) == 1: raise self._fail(1002, "a close frame of one byte")
            if len(payload) >= 2:
                code = int.from_bytes(payload[:2], "big")
                if not (1000 <= code <= 1014 and code not in (1004, 1005, 1006)) and not 3000 <= code <= 4999:
                    raise self._fail(1002, f"invalid close code {code}")
                try: reason = payload[2:].decode("utf-8")
                except UnicodeDecodeError: raise self._fail(1007, "a close reason that is not UTF-8") from None
            # the server's code stands even when the echo cannot be written
            if self.close_code is None: self.close_code, self.close_reason = code, reason
            try: self._sendClose(None if code == 1005 else code, "", _CLOSE_WAIT)  # the echo a browser sends
            except (WebSocketClosed, WriteTimeout): pass
            self._finish(code, reason)
            raise self._closedNow()

    def _message(self, deadline: float | None) -> str | bytes:
        while True:
            fin, rsv, opcode, payload = self._nextFrame(deadline)
            if opcode >= 8:
                if not fin or len(payload) > 125 or rsv: raise self._fail(1002, "an invalid control frame")
                if opcode not in (_CLOSE, _PING, _PONG): raise self._fail(1002, f"unknown opcode {opcode}")
                self._control(opcode, payload)
                continue
            if opcode not in (_TEXT, _BINARY, _CONTINUATION): raise self._fail(1002, f"unknown opcode {opcode}")
            if rsv & 0b011 or (rsv & 0b100 and (self._deflate is None or opcode == _CONTINUATION)):
                raise self._fail(1002, "reserved bits that no extension negotiated")
            if opcode == _CONTINUATION:
                if not self._partsOpcode: raise self._fail(1002, "a continuation frame without a message")
            else:
                if self._partsOpcode: raise self._fail(1002, "a new message inside a fragmented one")
                self._partsOpcode, self._partsDeflated = opcode, bool(rsv & 0b100)
            self._parts.append(payload)
            self._partsSize += len(payload)
            # compressed: deflate grows data by at most 5 bytes per 64 KiB stored block
            if self._max is not None and self._partsSize > (self._max + self._max // 64 + 1024 if self._partsDeflated else self._max):
                raise self._fail(1009, f"a message larger than max_message_size ({self._max} bytes)")
            if not fin: continue
            data = b"".join(self._parts)
            opcode, deflated = self._partsOpcode, self._partsDeflated
            self._parts, self._partsOpcode, self._partsDeflated, self._partsSize = [], 0, False, 0
            if deflated:
                try: data = self._deflate.decompress(data, self._max)  # type: ignore[union-attr]
                except OverflowError: raise self._fail(1009, f"a message larger than max_message_size ({self._max} bytes)") from None
                except zlib.error as exc: raise self._fail(1007, f"a message that does not inflate: {exc}") from None
            if opcode == _TEXT:
                try: return data.decode("utf-8")
                except UnicodeDecodeError: raise self._fail(1007, "a text message that is not UTF-8") from None
            return data

    def recv(self, timeout: float | None = None) -> str | bytes:
        """The next message; :class:`ReadTimeout` after ``timeout`` seconds (None: wait),
        :class:`WebSocketClosed` once the connection is closed."""
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        with self._rlock:
            if self.closed: raise self._closedNow()
            return self._message(deadline)

    def __iter__(self) -> Iterator[str | bytes]:
        while True:
            try: yield self.recv()
            except WebSocketClosed as exc:
                if exc.code in _NORMAL_CLOSE: return
                raise

    def close(self, code: int = 1000, reason: str = "", timeout: float = 5.0) -> None:
        """Close: send a close frame, wait up to ``timeout`` seconds for the server's
        (messages that arrive meanwhile are dropped), then end the connection."""
        if self.closed: return
        if code != 1000 and not 3000 <= code <= 4999:
            raise ValueError("close code is 1000 or 3000-4999 (as WebSocket.close() in a browser)")
        if len(reason.encode("utf-8")) > 123: raise ValueError("close reason is at most 123 bytes of UTF-8")
        deadline = time.monotonic() + max(0.0, timeout)
        try:
            if not self._sendClose(code, reason, timeout): self._finish(1006, "")  # a send holds it
        except (WebSocketClosed, WriteTimeout): pass
        if self._rlock.acquire(timeout=max(0.0, deadline - time.monotonic())):
            try:
                while not self.closed:
                    try: self._message(deadline)
                    except (WebSocketError, ReadTimeout): break
            finally: self._rlock.release()
        else:  # another thread receives: it sees the server's close
            self._closedEvent.wait(max(0.0, deadline - time.monotonic()))
        if self.close_code is None: self.close_code, self.close_reason = code, reason
        self._finish(code, reason)

    def __enter__(self) -> "WebSocket": return self
    def __exit__(self, *_: Any) -> None: self.close()

    def __repr__(self) -> str:
        state = f"closed {self.close_code}" if self.closed else "open"
        return f"<WebSocket {_safeUrl(self.url)} {state}>"


def _abandonWs(ws: WebSocket, stop: threading.Event) -> None:
    stop.set()
    if not ws.closed: ws._finish(1006, "")


class AsyncWebSocket:
    """The asyncio face of :class:`WebSocket`: a reader thread receives the messages into
    a queue of ``max_queue`` (then it waits, and so does the server's TCP window), sends run
    in the session's executor. ``recv()`` can be cancelled without losing a message."""

    def __init__(self, ws: WebSocket, loop: asyncio.AbstractEventLoop, maxQueue: int = 16) -> None:
        self.ws = ws
        self._loop = loop
        self._queue: asyncio.Queue[Any] = asyncio.Queue(maxQueue)
        self._stop = threading.Event()
        # the reader holds no reference to self: an AsyncWebSocket that is dropped unclosed
        # is collected, and the finalizer ends its connection and its reader
        self._reader = threading.Thread(target=AsyncWebSocket._read, args=(ws, self._queue, loop, self._stop),
                                        name="tamamo-ws", daemon=True)
        self._reader.start()
        weakref.finalize(self, _abandonWs, ws, self._stop)

    url = property(lambda self: self.ws.url)
    response = property(lambda self: self.ws.response)
    subprotocol = property(lambda self: self.ws.subprotocol)
    extensions = property(lambda self: self.ws.extensions)
    close_code = property(lambda self: self.ws.close_code)
    close_reason = property(lambda self: self.ws.close_reason)
    closed = property(lambda self: self.ws.closed)

    @staticmethod
    def _read(ws: WebSocket, queue: "asyncio.Queue[Any]", loop: asyncio.AbstractEventLoop,
              stop: threading.Event) -> None:
        async def put(item: Any) -> bool:
            try: await asyncio.wait_for(queue.put(item), 1.0)
            except asyncio.TimeoutError: return False
            return True
        while not stop.is_set():
            try: item: Any = ws.recv()
            except BaseException as exc: item = exc
            # a full queue: wait for room a second at a time, until close() stops the reader
            while not stop.is_set():
                try:
                    if asyncio.run_coroutine_threadsafe(put(item), loop).result(): break
                except Exception: return  # the loop is gone
            if isinstance(item, BaseException): return

    async def recv(self, timeout: float | None = None) -> str | bytes:
        if self._stop.is_set(): raise self.ws._closedNow()  # closed here: what is left was dropped
        try: item = await asyncio.wait_for(self._queue.get(), timeout)
        except asyncio.TimeoutError:
            raise ReadTimeout(f"no WebSocket message within the timeout [{_safeUrl(self.url)}]",
                              kind="read_timeout", stage="websocket", url=_safeUrl(self.url)) from None
        if isinstance(item, BaseException):
            self._queue.put_nowait(item)  # every later recv() raises it too
            raise item
        return item

    def __aiter__(self) -> AsyncIterator[str | bytes]: return self._iterate()

    async def _iterate(self) -> AsyncIterator[str | bytes]:
        while True:
            try: yield await self.recv()
            except WebSocketClosed as exc:
                if exc.code in _NORMAL_CLOSE: return
                raise

    @staticmethod
    async def _inExecutor(fn: Any, *args: Any) -> Any:
        from . import _executor  # configure_executor() replaces it
        return await asyncio.wrap_future(_executor.submit(fn, *args))

    async def send(self, message: str | bytes | bytearray | memoryview) -> None:
        await self._inExecutor(self.ws.send, message)

    async def ping(self, data: bytes = b"") -> None:
        await self._inExecutor(self.ws.ping, data)

    async def close(self, code: int = 1000, reason: str = "", timeout: float = 5.0) -> None:
        self._stop.set()
        await self._inExecutor(self.ws.close, code, reason, timeout)
        while not self._queue.empty(): self._queue.get_nowait()  # dropped, as the sync close drops them
        try: self._queue.put_nowait(self.ws._closedNow())  # later recv() calls raise it
        except asyncio.QueueFull: pass

    async def __aenter__(self) -> "AsyncWebSocket": return self
    async def __aexit__(self, *_: Any) -> None: await self.close()

    def __repr__(self) -> str: return repr(self.ws).replace("<WebSocket", "<AsyncWebSocket", 1)
