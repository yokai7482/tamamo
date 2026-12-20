"""requests on tamamo: a transport adapter that sends the requests of a ``requests.Session``
through a tamamo session, with a browser profile's TLS, HTTP/2 and headers::

    import requests
    from tamamo.adapters.requests import TamamoAdapter

    s = requests.Session()
    adapter = TamamoAdapter(profile="chrome_146")
    s.mount("https://", adapter)
    s.mount("http://", adapter)

requests keeps its redirects, cookies, auth, hooks and proxy settings; tamamo sends each hop.
See docs/adapters.md.
"""
from __future__ import annotations

import http.client
import io
import os
import threading
import zlib
from datetime import timedelta
from http import HTTPStatus
from typing import Any, Iterator, Mapping
from urllib.parse import urlsplit

import requests
from requests import exceptions as rexc
from requests.adapters import BaseAdapter
from requests.cookies import extract_cookies_to_jar
from requests.structures import CaseInsensitiveDict
from requests.utils import default_headers, get_encoding_from_headers, prepend_scheme_if_needed, select_proxy
from urllib3.response import HTTPResponse, _get_decoder
from urllib3.util import Timeout as Urllib3Timeout

import tamamo

from ._shared import chunks, dropDefaults, headerText, nativelyDecoded, openSession, timeoutConfig

__all__ = ["TamamoAdapter"]

# requests.Session's own headers (User-Agent python-requests/x, Accept-Encoding, Accept */*,
# Connection keep-alive): with these values they give way to the profile's headers and order
_DEFAULTS = {name.lower(): value for name, value in default_headers().items()}
# a session the adapter makes: requests passes the proxies it resolved (the environment's
# included, when its trust_env is on) with each request, and timeout=None means no limit
_SESSION_DEFAULTS = {"trust_env": False, "timeout": None}
_VERSIONS = {"1.1": 11, "2": 20, "3": 30}  # urllib3's HTTPResponse.version


class TamamoAdapter(BaseAdapter):
    """A requests transport adapter over a :class:`tamamo.Session`: the one given with
    ``session=`` (its cookie jar is replaced by one that keeps nothing, since requests owns
    cookies) or a new one from Session options (``profile=`` is ``client_identifier=``),
    which :meth:`close` closes (a later request opens a new one, as HTTPAdapter opens new
    pools). requests' per-request ``verify=`` and ``cert=`` other than the defaults (True,
    None) take a second session of the same options; an adapter given a session cannot make
    one and raises :class:`tamamo.SessionConfigurationError` instead, except for the CA bundle
    of REQUESTS_CA_BUNDLE or CURL_CA_BUNDLE, which requests turns into ``verify=``: the
    given session's own verification applies then."""

    def __init__(self, session: tamamo.Session | None = None, *, profile: str | None = None, **options: Any) -> None:
        super().__init__()
        self.session, self._owned = openSession(tamamo.Session, session, profile, options, _SESSION_DEFAULTS,
                                                "TamamoAdapter")
        self._options = dict(options)  # client_identifier included, for new sessions and other verify= / cert=
        self._variants: dict[tuple[Any, Any], tamamo.Session] = {}
        self._lock = threading.Lock()

    def send(self, request: requests.PreparedRequest, stream: bool = False, timeout: Any = None,
             verify: bool | str = True, cert: Any = None, proxies: Mapping[str, str] | None = None) -> requests.Response:
        """One hop of ``request`` (requests follows redirects itself), sent by tamamo."""
        session = self._sessionFor(verify, cert)
        body = request.body
        streamed = body is not None and not isinstance(body, (bytes, bytearray, memoryview, str)) and not hasattr(body, "read")
        try: pairs = [(_text(k), headerText(v, _text(k))) for k, v in request.headers.items()]
        except ValueError as exc: raise rexc.InvalidHeader(str(exc), request=request) from None
        headers = dropDefaults(pairs, _DEFAULTS,
                               body=bool(body) or streamed, streamed=streamed)
        options: dict[str, Any] = {"headers": headers, "allow_redirects": False, "stream": stream}
        if body is not None:
            options["data"] = chunks(body) if streamed else bytes(body) if isinstance(body, (bytearray, memoryview)) else body
        if timeout is not None: options["timeout"] = _timeout(timeout)
        proxy = _proxy(request.url or "", proxies)
        if proxy: options["proxy"] = proxy  # else the session's own route: direct for a session made here
        try: response = session.request(request.method or "GET", request.url or "", **options)
        except tamamo.RequestError as exc: raise _error(exc, request) from exc
        return self.build_response(request, response)

    def build_response(self, request: requests.PreparedRequest, response: tamamo.Response) -> requests.Response:
        """A requests.Response over tamamo's, as HTTPAdapter builds one over urllib3's."""
        result = requests.Response()
        result.status_code = response.status_code
        # repeated headers joined with ", ", as urllib3's HTTPHeaderDict gives them to requests
        result.headers = CaseInsensitiveDict({name: ", ".join(values) for name, values in response.headers.items()})
        result.encoding = get_encoding_from_headers(result.headers)
        try: result.reason = HTTPStatus(response.status_code).phrase
        except ValueError: result.reason = ""
        result.raw = _Body(response, request, result.headers, result.reason)
        result.url = request.url or ""
        result.request, result.connection = request, self
        result.elapsed = timedelta(seconds=response.elapsed)
        extract_cookies_to_jar(result.cookies, request, result.raw)
        return result

    def close(self) -> None:
        """Close the sessions the adapter made; a session given with ``session=`` stays open."""
        with self._lock: variants, self._variants = list(self._variants.values()), {}
        for session in variants: session.close()
        if self._owned: self.session.close()

    def _sessionFor(self, verify: Any, cert: Any) -> tamamo.Session:
        """requests passes verify= and cert= with every request, tamamo fixes them per session:
        requests' defaults (True, None) take the session's own; other values a session of the
        same options with them, made once. A session the adapter made and close() closed is
        made again."""
        if self._owned and self.session._core._closed:
            with self._lock:
                if self.session._core._closed:
                    self.session, _ = openSession(tamamo.Session, None, None, dict(self._options), _SESSION_DEFAULTS,
                                                  "TamamoAdapter")
        if verify is True and cert is None: return self.session
        if isinstance(verify, os.PathLike): verify = os.fspath(verify)
        if isinstance(cert, list): cert = tuple(cert)
        core = self.session._core
        if verify == core.verify and cert == (tuple(core.cert) if isinstance(core.cert, list) else core.cert):
            return self.session
        if not self._owned and cert is None and isinstance(verify, str) and \
                verify in (os.environ.get("REQUESTS_CA_BUNDLE"), os.environ.get("CURL_CA_BUNDLE")):
            return self.session  # the environment's bundle, not the caller's choice: the session's own applies
        if not self._owned:
            raise tamamo.SessionConfigurationError(
                f"verify={verify!r}, cert={cert!r} differ from the tamamo session's, which fixes them: create "
                "the session with them, or pass Session options to TamamoAdapter instead of session=")
        with self._lock:
            variant = self._variants.get((verify, cert))
            if variant is None or variant._core._closed:
                variant, _ = openSession(tamamo.Session, None, None, {**self._options, "verify": verify, "cert": cert},
                                         _SESSION_DEFAULTS, "TamamoAdapter")
                self._variants[(verify, cert)] = variant
        return variant


class _Original:
    """Stands in for http.client.HTTPResponse where requests reads the headers for cookies:
    extract_cookies_to_jar(jar, request, raw) reads ``raw._original_response.msg``."""
    __slots__ = ("msg",)

    def __init__(self, msg: http.client.HTTPMessage) -> None: self.msg = msg
    def info(self) -> http.client.HTTPMessage: return self.msg


class _Body(io.IOBase):
    """``Response.raw``: the body as a file object, read from tamamo's response as it comes
    (``stream=True``) or from memory. tamamo has decoded it (gzip, deflate, br, zstd), so
    read() and stream() return it decoded whatever ``decode_content`` says; Content-Encoding
    stays in the headers, as with urllib3. requests' iter_content prefers stream()."""

    def __init__(self, response: tamamo.Response, request: requests.PreparedRequest,
                 headers: CaseInsensitiveDict[str], reason: str) -> None:
        super().__init__()
        self._response, self._request = response, request
        self._chunks = response.iter_bytes()
        self._pending = b""
        self._decoder = _decoder(response)
        self._read = 0
        message = http.client.HTTPMessage()
        for name, values in response.headers.items():
            for value in values: message[name] = value  # adds: Set-Cookie stays one header per cookie
        self._original_response = _Original(message)
        self.headers, self.status, self.reason = headers, response.status_code, reason
        self.version = _VERSIONS.get(response.http_version, 11)
        self.decode_content = True

    def readable(self) -> bool: return True

    def read(self, amt: int | None = None, decode_content: bool | None = None, cache_content: bool = False) -> bytes:
        """``amt`` bytes (fewer at the end), or the rest of the body for None."""
        if amt is not None and amt < 0: amt = None
        parts: list[bytes] = []
        size = 0
        while amt is None or size < amt:
            if not self._pending:
                self._pending = self._next()
                if not self._pending: break
            part = self._pending if amt is None else self._pending[:amt - size]
            self._pending = self._pending[len(part):]
            parts.append(part)
            size += len(part)
        return b"".join(parts)

    def readinto(self, buffer: Any) -> int:
        view = memoryview(buffer).cast("B")
        data = self.read(len(view))
        view[:len(data)] = data
        return len(data)

    def stream(self, amt: int | None = 2 ** 16, decode_content: bool | None = None) -> Iterator[bytes]:
        """urllib3's stream(): chunks of ``amt`` bytes, or for None the body as it arrives."""
        while True:
            if amt: data = self.read(amt)
            else: data, self._pending = self._pending or self._next(), b""
            if not data: return
            yield data

    def release_conn(self) -> None:
        pass  # tamamo pools the connections itself

    def tell(self) -> int:
        """The bytes of the body read so far (urllib3 counts them before decoding)."""
        return self._read

    def isclosed(self) -> bool: return self.closed

    @property
    def length_remaining(self) -> int | None: return None  # unknown: the body comes decoded

    def close(self) -> None:
        if not self.closed:
            self._chunks.close()
            self._response.close()
        super().close()

    def _next(self) -> bytes:
        """The next part of the body, b"" at its end."""
        while True:
            try: data = next(self._chunks, None)
            except tamamo.RequestError as exc: raise _error(exc, self._request) from exc
            if data is not None: self._read += len(data)
            decoder = self._decoder
            if decoder is None: return data or b""
            try:
                if data is None:
                    self._decoder = None
                    return decoder.flush()
                data = decoder.decompress(data)
            except (OSError, zlib.error, ValueError) as exc:
                self._decoder = None
                raise rexc.ContentDecodingError(f"Received response with content-encoding: {self.headers.get('content-encoding')}, "
                                                f"but failed to decode it: {exc}", request=self._request) from exc
            if data: return data


def _decoder(response: tamamo.Response) -> Any:
    """urllib3's decoder for the codings tamamo did not decode (see nativelyDecoded), such as
    x-gzip or the second of "gzip, gzip", chosen as urllib3 chooses one; None for none."""
    codings = [value for name, values in response.headers.items() if name.lower() == "content-encoding" for value in values]
    if nativelyDecoded(codings): codings = codings[1:]
    mode = ", ".join(codings).lower()
    known = HTTPResponse.CONTENT_DECODERS
    if mode in known or ("," in mode and any(coding.strip() in known for coding in mode.split(","))):
        return _get_decoder(mode)
    return None


def _text(value: str | bytes) -> str:
    return value.decode("latin-1") if isinstance(value, bytes) else value


def _timeout(timeout: Any) -> tamamo.TimeoutConfig:
    """requests' timeout: a number limits connecting and each read, as in requests, and a
    (connect, read) tuple each of them; neither limits the whole exchange. urllib3's Timeout,
    which HTTPAdapter takes too, gives its connect, read and total limits."""
    if isinstance(timeout, Urllib3Timeout):
        def limit(value: Any) -> float | None:  # urllib3's default marker: no limit, as requests passes it
            return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None
        connect, read, total = limit(timeout._connect), limit(timeout._read), limit(timeout.total)
        if total is not None and (connect is None or total < connect): connect = total
        return tamamo.TimeoutConfig(connect=connect, read=read, total=total)
    if isinstance(timeout, tuple):
        try: connect, read = timeout
        except ValueError:
            raise ValueError(f"Invalid timeout {timeout}. Pass a (connect, read) timeout tuple, "
                             "or a single float to set both timeouts to the same value.") from None
        return timeoutConfig(connect, read)
    return timeoutConfig(timeout, timeout)


def _proxy(url: str, proxies: Mapping[str, str] | None) -> str | None:
    """The proxy requests chose for the URL (as HTTPAdapter picks it), or None."""
    proxy = select_proxy(url, proxies) if proxies else None
    if not proxy: return None
    proxy = prepend_scheme_if_needed(proxy, "http")
    if not urlsplit(proxy).hostname:
        raise rexc.InvalidProxyURL("Please check proxy URL. It is malformed and could be missing the host.")
    return proxy


def _error(exc: tamamo.RequestError, request: requests.PreparedRequest) -> rexc.RequestException:
    """requests' exception for a tamamo one (which stays its __cause__), as HTTPAdapter maps
    urllib3's: a body cut off while it is read is a ChunkedEncodingError, as in requests."""
    message = str(exc)
    kind: type[rexc.RequestException]
    if isinstance(exc, tamamo.ConnectTimeout): kind = rexc.ConnectTimeout
    elif isinstance(exc, tamamo.ReadTimeout): kind = rexc.ReadTimeout
    elif isinstance(exc, tamamo.Timeout): kind = rexc.Timeout  # write, or the session's total limit
    elif isinstance(exc, tamamo.ProxyError): kind = rexc.ProxyError
    elif isinstance(exc, tamamo.TLSError): kind = rexc.SSLError
    elif isinstance(exc, (tamamo.ConnectError, tamamo.ConnectionClosed)):
        kind = rexc.ChunkedEncodingError if exc.stage == "body" else rexc.ConnectionError
    elif isinstance(exc, tamamo.InvalidRequestError):
        kind = rexc.InvalidHeader if message.startswith("invalid header") else rexc.InvalidURL if "URL" in message \
            else rexc.RequestException
    else: kind = rexc.RequestException
    return kind(message, request=request)
