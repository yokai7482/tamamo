"""A Scrapy download handler that sends requests through tamamo, so a spider's traffic has
a browser profile's TLS, HTTP/2, and header fingerprint::

    TWISTED_REACTOR = "twisted.internet.asyncioreactor.AsyncioSelectorReactor"
    DOWNLOAD_HANDLERS = {
        "http": "tamamo.adapters.scrapy.TamamoDownloadHandler",
        "https": "tamamo.adapters.scrapy.TamamoDownloadHandler",
    }
    TAMAMO_PROFILE = "chrome_160"           # optional, tamamo's default profile otherwise
    TAMAMO_SESSION_OPTIONS = {"http_version": "2"}   # optional, extra Session options

Scrapy's middlewares keep redirects, cookies, retries, and decompression; tamamo sends one
request and returns one response. See docs/scrapy.md.
"""
from __future__ import annotations

import ipaddress
import logging
import time
from base64 import b64decode
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit

import scrapy.exceptions as scrapyExceptions
from scrapy.core.downloader.handlers import DownloadHandlers
from scrapy.downloadermiddlewares import httpcompression
from scrapy.exceptions import NotConfigured
from scrapy.http import Headers
from scrapy.responsetypes import responsetypes
from scrapy.settings import default_settings
from scrapy.utils.defer import deferred_from_coro
from twisted.internet import error as twistedErrors
from twisted.internet.defer import CancelledError

import tamamo
from tamamo.adapters._shared import NoCookies, headerText, nativelyDecoded

if TYPE_CHECKING:
    from scrapy.crawler import Crawler
    from scrapy.http import Request, Response
    from scrapy.spiders import Spider
    from twisted.internet.defer import Deferred

__all__ = ["TamamoDownloadHandler"]

logger = logging.getLogger(__name__)

ASYNCIO_REACTOR = "twisted.internet.asyncioreactor.AsyncioSelectorReactor"

# Scrapy >= 2.14 awaits `async def download_request(request)`; older versions call
# download_request(request, spider) and wait on a Deferred
_ASYNC_API = hasattr(DownloadHandlers, "download_request_async")


def _scrapyError(name: str, fallback: type[Exception]) -> type[Exception]:
    # newer Scrapy has its own download errors in RETRY_EXCEPTIONS; older versions retry Twisted's
    return getattr(scrapyExceptions, name, fallback)


_TimeoutError = _scrapyError("DownloadTimeoutError", twistedErrors.TimeoutError)
_ConnectTimeoutError = _scrapyError("DownloadTimeoutError", twistedErrors.TCPTimedOutError)
_RefusedError = _scrapyError("DownloadConnectionRefusedError", twistedErrors.ConnectionRefusedError)
_DnsError = _scrapyError("CannotResolveHostError", twistedErrors.DNSLookupError)
_FailedError = _scrapyError("DownloadFailedError", twistedErrors.ConnectionLost)
_CancelledError = _scrapyError("DownloadCancelledError", CancelledError)

_PROTOCOLS = {"1.1": "HTTP/1.1", "2": "h2", "3": "h3"}


def _error(cls: type[Exception], message: str) -> Exception:
    # Twisted's ConnectError family takes an OSError first and the message as string=
    return cls(string=message) if issubclass(cls, twistedErrors.ConnectError) else cls(message)


def _asyncioReady() -> bool:
    try:
        from scrapy.utils.asyncio import is_asyncio_available  # Scrapy >= 2.14
    except ImportError:
        from scrapy.utils.reactor import is_asyncio_reactor_installed
        try: return is_asyncio_reactor_installed()
        except RuntimeError: return False  # no reactor installed
    try: return is_asyncio_available()
    except RuntimeError: return False


def _scrapyDefaults() -> dict[str, bytes]:
    """Header values that Scrapy adds on its own (lowercase name -> value): dropping them lets
    the profile's own headers and order through."""
    defaults = {name.lower(): value.encode() for name, value in default_settings.DEFAULT_REQUEST_HEADERS.items()}
    defaults["user-agent"] = default_settings.USER_AGENT.encode()
    # HttpCompressionMiddleware's value; older Scrapy builds the list from the installed decoders
    defaults["accept-encoding"] = b", ".join(httpcompression.ACCEPTED_ENCODINGS)
    return defaults


def _localAddress(value: str | tuple[str, int]) -> str:
    host, port = (value, 0) if isinstance(value, str) else value
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _ipAddress(response: tamamo.Response) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    remote = (getattr(response, "connection_info", None) or {}).get("remote_address") or ""
    try: return ipaddress.ip_address(remote.rsplit(":", 1)[0].strip("[]"))
    except ValueError: return None


def _responseHeaders(response: tamamo.Response, method: str, size: int) -> Headers:
    headers = Headers({name: list(values) for name, values in response.headers.items()})
    codings = headers.getlist("Content-Encoding")
    if method != "HEAD" and nativelyDecoded([coding.decode("latin-1") for coding in codings]):
        # tamamo has decoded the body already: HttpCompressionMiddleware must not decode it again
        if len(codings) > 1: headers.setlist("Content-Encoding", codings[1:])
        else: del headers["Content-Encoding"]
        if b"Content-Length" in headers: headers["Content-Length"] = str(size)
    return headers


def _translate(exc: tamamo.TLSClientError, url: str, timeout: float) -> Exception | None:
    """The Scrapy (or Twisted) error that RetryMiddleware handles for a tamamo error; None
    leaves the tamamo error as it is (an invalid request is not worth a retry)."""
    if isinstance(exc, tamamo.Timeout):
        cls = _ConnectTimeoutError if isinstance(exc, tamamo.ConnectTimeout) else _TimeoutError
        return _error(cls, f"Getting {url} took longer than {timeout} seconds.")
    if isinstance(exc, (tamamo.InvalidRequestError, tamamo.SessionConfigurationError)): return None
    # tamamo's message names the method and the URL already
    if isinstance(exc, tamamo.RequestCancelled): return _error(_CancelledError, str(exc))
    if isinstance(exc, tamamo.ConnectError) and exc.kind == "dns": return _error(_DnsError, str(exc))
    if isinstance(exc, tamamo.ConnectError) and exc.kind in ("connect", "proxy"): return _error(_RefusedError, str(exc))
    return _error(_FailedError, str(exc))


class _TamamoHandler:
    lazy = False  # build at startup, so a wrong reactor or bad options show up at once

    def __init__(self, crawler: Crawler) -> None:
        if not _asyncioReady():
            message = f"TamamoDownloadHandler needs TWISTED_REACTOR = {ASYNCIO_REACTOR!r}: tamamo.AsyncSession runs on asyncio"
            logger.error(message)
            raise NotConfigured(message)
        settings = crawler.settings
        options = dict(settings.getdict("TAMAMO_SESSION_OPTIONS"))
        if "cookies" in options:
            message = "TAMAMO_SESSION_OPTIONS must not set cookies: Scrapy's CookiesMiddleware owns them"
            logger.error(message)
            raise NotConfigured(message)
        if settings.get("TAMAMO_PROFILE"): options["client_identifier"] = settings.get("TAMAMO_PROFILE")
        # HttpProxyMiddleware puts the environment's proxies into meta["proxy"]; without it,
        # a request goes direct unless the options name a proxy
        options.setdefault("proxy", "")
        bindAddress = settings.get("DOWNLOAD_BIND_ADDRESS")
        if bindAddress and "local_address" not in options: options["local_address"] = _localAddress(bindAddress)
        self._crawler = crawler
        self._options = options
        self._maxSize = settings.getint("DOWNLOAD_MAXSIZE")
        self._warnSize = settings.getint("DOWNLOAD_WARNSIZE")
        self._timeout = settings.getfloat("DOWNLOAD_TIMEOUT")
        self._proxyEncoding = settings.get("HTTPPROXY_AUTH_ENCODING") or "latin-1"
        self._defaults = _scrapyDefaults()
        # one session per local address (meta["bindaddress"]); this one checks the options now
        self._sessions: dict[str | None, tamamo.AsyncSession] = {None: tamamo.AsyncSession(**options, cookies=NoCookies())}

    @classmethod
    def from_crawler(cls, crawler: Crawler) -> _TamamoHandler:
        return cls(crawler)

    def _session(self, bindAddress: str | tuple[str, int] | None) -> tamamo.AsyncSession:
        key = _localAddress(bindAddress) if bindAddress else None
        if key == self._options.get("local_address"): key = None  # the address of the first session
        if key not in self._sessions:
            self._sessions[key] = tamamo.AsyncSession(**{**self._options, "local_address": key}, cookies=NoCookies())
        return self._sessions[key]

    def _limit(self, request: Request, name: str, default: int) -> int:
        # meta wins over the spider attribute, which wins over the setting, as in Scrapy's handlers
        return int(request.meta.get(name, getattr(self._crawler.spider, name, default)))

    def _headers(self, request: Request) -> dict[str, str | None]:
        headers: dict[str, str | None] = {}
        for rawName, values in request.headers.items():
            name = rawName.decode("latin-1")
            lower = name.lower()
            # tamamo computes Content-Length; Proxy-Authorization goes into the proxy URL
            if lower in ("content-length", "proxy-authorization"): continue
            if not values:  # headers={"Name": None}: the spider wants no such header at all
                headers[name] = None
                continue
            value = (b"; " if lower == "cookie" else b", ").join(values)
            if self._defaults.get(lower) == value: continue
            headers[name] = headerText(value, name)
        return headers

    def _proxy(self, request: Request) -> str | None:
        if "proxy" not in request.meta: return None
        proxy = request.meta["proxy"]
        if not proxy: return ""
        if "://" not in proxy: proxy = "http://" + proxy
        auth = request.headers.get(b"Proxy-Authorization") or b""
        parts = urlsplit(proxy)
        if auth[:6].lower() == b"basic " and not parts.username:
            try: user, _, password = b64decode(auth[6:].strip(), validate=True).decode(self._proxyEncoding).partition(":")
            except (ValueError, UnicodeDecodeError) as exc:  # binascii.Error is a ValueError
                raise ValueError(f"the Proxy-Authorization header of {request.url} is not Basic credentials "
                                 f"in base64 ({exc}): tamamo puts them into the proxy URL") from None
            proxy = parts._replace(netloc=f"{quote(user, safe='')}:{quote(password, safe='')}@{parts.netloc}").geturl()
        return proxy

    async def _download(self, request: Request) -> Response:
        meta = request.meta
        timeout = float(meta.get("download_timeout", self._timeout) or 0)
        maxSize = self._limit(request, "download_maxsize", self._maxSize)
        warnSize = self._limit(request, "download_warnsize", self._warnSize)
        kwargs: dict[str, Any] = {"headers": self._headers(request), "allow_redirects": False}
        if timeout: kwargs["timeout"] = timeout
        if maxSize: kwargs["max_content_size"] = maxSize
        # Scrapy's own handler sends Content-Length: 0 for an empty POST, a browser does too
        if request.body or request.method == "POST": kwargs["data"] = request.body
        proxy = self._proxy(request)
        if proxy is not None: kwargs["proxy"] = proxy
        session = self._session(meta.get("bindaddress"))
        started = time.monotonic()
        try:
            response = await session.request(request.method, request.url, **kwargs)
        except tamamo.ResponseTooLarge as exc:
            message = f"Cancelling download of {request.url}: response size larger than download max size ({maxSize})."
            logger.warning(message)
            raise _error(_CancelledError, message) from exc
        except tamamo.TLSClientError as exc:
            mapped = _translate(exc, request.url, timeout)
            if mapped is None: raise
            raise mapped from exc
        meta["download_latency"] = time.monotonic() - started
        body = response.content
        if warnSize and len(body) >= warnSize:
            logger.warning("Received (%(size)s) bytes larger than download warn size (%(warnsize)s) in request %(request)s.",
                           {"size": len(body), "warnsize": warnSize, "request": request})
        headers = _responseHeaders(response, request.method, len(body))
        cls = responsetypes.from_args(headers=headers, url=request.url, body=body)
        return cls(url=request.url, status=response.status_code, headers=headers, body=body, flags=[],
                   ip_address=_ipAddress(response),
                   protocol=_PROTOCOLS.get(response.http_version) or response.used_protocol or None)

    async def _close(self) -> None:
        sessions, self._sessions = list(self._sessions.values()), {}
        for session in sessions: await session.close()


if _ASYNC_API:
    class TamamoDownloadHandler(_TamamoHandler):
        """Scrapy download handler for ``http`` and ``https`` over a tamamo.AsyncSession."""

        async def download_request(self, request: Request) -> Response:
            return await self._download(request)

        async def close(self) -> None:
            await self._close()
else:
    class TamamoDownloadHandler(_TamamoHandler):  # type: ignore[no-redef]
        """Scrapy download handler for ``http`` and ``https`` over a tamamo.AsyncSession."""

        def download_request(self, request: Request, spider: Spider) -> Deferred[Response]:
            return deferred_from_coro(self._download(request))

        def close(self) -> Deferred[None]:
            return deferred_from_coro(self._close())
