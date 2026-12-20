"""httpx on tamamo: transports that send the requests of ``httpx.Client`` and
``httpx.AsyncClient`` through a tamamo session, with a browser profile's TLS, HTTP/2 and
headers::

    import httpx
    from tamamo.adapters.httpx import AsyncTamamoTransport, TamamoTransport

    with httpx.Client(transport=TamamoTransport(profile="chrome_146")) as client:
        client.get("https://example.com/")
    async with httpx.AsyncClient(transport=AsyncTamamoTransport(profile="chrome_146")) as client:
        await client.get("https://example.com/")

httpx keeps its redirects, cookies, auth and event hooks; tamamo sends each hop.
See docs/adapters.md.
"""
from __future__ import annotations

from typing import Any, AsyncIterator, Iterator

import httpx

import tamamo

from ._shared import chunks, dropDefaults, nativelyDecoded, openSession, timeoutConfig

__all__ = ["AsyncTamamoTransport", "TamamoTransport"]


def _clientDefaults() -> dict[str, str]:
    """httpx's own client headers (User-Agent python-httpx/x, Accept */*, Accept-Encoding,
    Connection keep-alive), read from a client so that every httpx version's are the ones."""
    with httpx.Client(transport=httpx.BaseTransport(), trust_env=False) as client:
        return {name.lower(): value for name, value in client.headers.items()}


# with these values they give way to the profile's headers and order
_DEFAULTS = _clientDefaults()
_VERSIONS = {"1.1": b"HTTP/1.1", "2": b"HTTP/2", "3": b"HTTP/3"}


class TamamoTransport(httpx.BaseTransport):
    """``transport=`` for :class:`httpx.Client` over a :class:`tamamo.Session`: the one given
    with ``session=`` (its cookie jar is replaced by one that keeps nothing, since httpx owns
    cookies) or a new one from Session options (``profile=`` is ``client_identifier=``),
    which :meth:`close` (and so the client's close) closes. TLS verification, client
    certificates and proxies are the session's: httpx.Client's verify=, cert= and proxy=
    apply to its own transports only."""

    def __init__(self, session: tamamo.Session | None = None, *, profile: str | None = None, **options: Any) -> None:
        self.session, self._owned = openSession(tamamo.Session, session, profile, options, {}, "TamamoTransport")

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        try: body: Any = request.content
        except httpx.RequestNotRead: body = chunks(request.stream)  # streamed content, as it comes
        try:
            response = self.session.request(request.method, str(request.url), **_options(request, body))
        except tamamo.RequestError as exc: raise _error(exc, request) from exc
        return _response(response, request, _Stream(response, request))

    def close(self) -> None:
        """Close the session the transport made; a session given with ``session=`` stays open."""
        if self._owned: self.session.close()


class AsyncTamamoTransport(httpx.AsyncBaseTransport):
    """``transport=`` for :class:`httpx.AsyncClient` over a :class:`tamamo.AsyncSession`;
    otherwise as :class:`TamamoTransport`."""

    def __init__(self, session: tamamo.AsyncSession | None = None, *, profile: str | None = None,
                 **options: Any) -> None:
        self.session, self._owned = openSession(tamamo.AsyncSession, session, profile, options, {},
                                                "AsyncTamamoTransport")

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        try: body: Any = request.content
        except httpx.RequestNotRead: body = _achunks(request.stream)
        try:
            response = await self.session.request(request.method, str(request.url), **_options(request, body))
        except tamamo.RequestError as exc: raise _error(exc, request) from exc
        return _response(response, request, _AsyncStream(response, request))

    async def aclose(self) -> None:
        if self._owned: await self.session.close()


class _Stream(httpx.SyncByteStream):
    """The response body as tamamo reads it (decoded): iterating reads, close() ends it."""

    def __init__(self, response: tamamo.Response, request: httpx.Request) -> None:
        self._response, self._request = response, request

    def __iter__(self) -> Iterator[bytes]:
        try: yield from self._response.iter_bytes()
        except tamamo.RequestError as exc: raise _error(exc, self._request) from exc

    def close(self) -> None: self._response.close()


class _AsyncStream(httpx.AsyncByteStream):
    def __init__(self, response: tamamo.Response, request: httpx.Request) -> None:
        self._response, self._request = response, request

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            async for chunk in self._response.aiter_bytes(): yield chunk
        except tamamo.RequestError as exc: raise _error(exc, self._request) from exc

    async def aclose(self) -> None: await self._response.aclose()


async def _achunks(stream: Any) -> AsyncIterator[bytes]:
    """A streamed request body (an async iterable) for AsyncSession, which takes async iterators."""
    async for chunk in stream:
        if chunk: yield bytes(chunk)


def _options(request: httpx.Request, body: Any) -> dict[str, Any]:
    """The tamamo request options of an httpx request: one hop (httpx follows redirects), the
    body read from the network (stream=True), the headers without httpx's own defaults,
    and the limits of the request's timeout extension (no pool limit: tamamo has no pool wait)."""
    streamed = not isinstance(body, bytes)
    encoding = request.headers.encoding
    pairs = ((name.decode(encoding), value.decode(encoding)) for name, value in request.headers.raw)
    # httpx sets Host from the URL; tamamo does that too, in the profile's place
    headers = dropDefaults(pairs, _DEFAULTS, body=streamed or bool(body), streamed=streamed,
                           extra={"host": request.url.netloc.decode("ascii")})
    options: dict[str, Any] = {"headers": headers, "allow_redirects": False, "stream": True}
    if streamed or body: options["data"] = body
    timeout = request.extensions.get("timeout")
    if timeout: options["timeout"] = timeoutConfig(timeout.get("connect"), timeout.get("read"), timeout.get("write"))
    return options


def _response(response: tamamo.Response, request: httpx.Request, stream: httpx.SyncByteStream | httpx.AsyncByteStream) -> httpx.Response:
    """httpx's response over tamamo's. When tamamo has decoded the body (see nativelyDecoded),
    httpx would decode it again by Content-Encoding: the header of that coding goes, with the
    Content-Length of the encoded body. Codings tamamo did not decode keep their headers, and
    httpx decodes them as over its own transport; a HEAD response, without a body, keeps all."""
    headers = [(name, value) for name, values in response.headers.items() for value in values]
    codings = [value for name, value in headers if name.lower() == "content-encoding"]
    if request.method != "HEAD" and nativelyDecoded(codings):
        kept, first = [], True
        for name, value in headers:
            lower = name.lower()
            if lower == "content-length" or (lower == "content-encoding" and first):
                first = first and lower != "content-encoding"
                continue
            kept.append((name, value))
        headers = kept
    return httpx.Response(response.status_code, headers=headers, stream=stream, request=request,
                          extensions={"http_version": _VERSIONS.get(response.http_version, b"HTTP/1.1")})


def _error(exc: tamamo.RequestError, request: httpx.Request) -> httpx.TransportError:
    """httpx's exception for a tamamo one (which stays its __cause__), as httpx maps httpcore's."""
    kind: type[httpx.TransportError]
    if isinstance(exc, tamamo.ConnectTimeout): kind = httpx.ConnectTimeout
    elif isinstance(exc, tamamo.ReadTimeout): kind = httpx.ReadTimeout
    elif isinstance(exc, tamamo.WriteTimeout): kind = httpx.WriteTimeout
    elif isinstance(exc, tamamo.Timeout): kind = httpx.TimeoutException  # the session's total limit
    elif isinstance(exc, tamamo.ProxyError): kind = httpx.ProxyError
    elif isinstance(exc, (tamamo.ProtocolError, tamamo.ConnectionClosed)): kind = httpx.RemoteProtocolError
    elif isinstance(exc, tamamo.ConnectError):
        kind = {"write": httpx.WriteError, "read": httpx.ReadError, "body": httpx.ReadError}.get(exc.stage or "", httpx.ConnectError)
    elif isinstance(exc, tamamo.InvalidRequestError): kind = httpx.LocalProtocolError
    else: kind = httpx.TransportError
    return kind(str(exc), request=request)
