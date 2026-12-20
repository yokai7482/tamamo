"""What the requests and httpx adapters share: the session they send through, the request
headers the library added on its own, and request bodies in the forms tamamo takes."""
from __future__ import annotations

from typing import Any, Iterable, Iterator, Mapping, Sequence

from .. import AsyncSession, CookieJar, Session, TimeoutConfig

# the codings the native layer decodes, when the first Content-Encoding header is exactly one
# of them (one lowercase coding); it passes any other body through as it came ("x-gzip",
# "GZIP", "gzip, gzip"), and a response keeps its Content-Encoding headers either way
NATIVE_CODINGS = frozenset({"gzip", "deflate", "br", "zstd"})


def nativelyDecoded(codings: Sequence[str]) -> bool:
    """Whether tamamo decoded a body of these Content-Encoding headers (one value per header,
    in order): then the first of them is done, and the others are still on the body."""
    return bool(codings) and codings[0].strip() in NATIVE_CODINGS


def headerText(value: str | bytes, name: str) -> str:
    """A header value for tamamo, which sends text as UTF-8: bytes must be UTF-8 (tamamo cannot
    send other bytes as they are, and replacing them would send something else)."""
    if isinstance(value, str): return value
    try: return value.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"the value of header {name!r} is not UTF-8: tamamo sends header values as UTF-8 text") from None


class NoCookies(CookieJar):
    """A jar that keeps nothing the server sets: the library on top owns cookies (it sends
    them in the Cookie header and stores Set-Cookie itself). tamamo has no per-request switch
    for its jar, which every request reads and every response updates."""

    def _applyNative(self, delta: list[dict[str, Any]]) -> None:
        pass


def openSession(kind: type[Session] | type[AsyncSession], session: Any, profile: str | None,
                options: dict[str, Any], defaults: Mapping[str, Any], owner: str) -> tuple[Any, bool]:
    """The session of an adapter and whether the adapter owns it (then it closes it): the
    session given, its jar replaced by NoCookies, or a new one from the options (``profile``
    is ``client_identifier``) and the adapter's defaults."""
    if session is not None:
        if profile is not None or options:
            raise TypeError(f"{owner}() takes either session= or Session options, not both")
        if not isinstance(session, kind):
            raise TypeError(f"{owner}(session=) must be a tamamo.{kind.__name__}, got {type(session).__name__}")
        core = session._core
        if not isinstance(core.cookies, NoCookies):
            if len(core.cookies):
                raise ValueError(f"{owner}(session=): the session's cookie jar is not empty; the library on top "
                                 "owns cookies through the adapter, so put them into its jar instead")
            core.cookies = NoCookies()  # the adapter takes the jar over: see NoCookies
        return session, False
    if "cookies" in options:
        raise TypeError(f"{owner}() takes no cookies=: the library on top owns cookies, set them there")
    if profile is not None:
        if "client_identifier" in options:
            raise TypeError(f"{owner}() takes profile= or client_identifier=, not both")
        options["client_identifier"] = profile
    return kind(**{**defaults, **options, "cookies": NoCookies()}), True


def dropDefaults(pairs: Iterable[tuple[str, str]], defaults: Mapping[str, str], *, body: bool, streamed: bool,
                 extra: Mapping[str, str] = {}) -> dict[str, str | None]:
    """The request headers for tamamo: without the ones whose value is the library's own default
    (the profile's headers and order apply then), without Content-Length (tamamo computes it;
    kept for a streamed body, whose length it declares) and Transfer-Encoding (tamamo chunks
    a body of unknown length). Repeated names are joined as one header, as servers read them.
    A body without a Content-Type of the caller gets none from tamamo either (bytes would get
    application/octet-stream), as the libraries send it."""
    headers: dict[str, str | None] = {}
    names: dict[str, str] = {}
    for name, value in pairs:
        low = name.lower()
        if defaults.get(low) == value or extra.get(low) == value or low == "transfer-encoding": continue
        if low == "content-length" and not streamed: continue
        if low in names:
            joint = "; " if low == "cookie" else ", "
            headers[names[low]] = f"{headers[names[low]]}{joint}{value}"
        else:
            names[low] = name
            headers[name] = value
    if body and "content-type" not in names: headers["Content-Type"] = None
    return headers


def chunks(body: Iterable[Any]) -> Iterator[bytes]:
    """A streamed body as bytes chunks (a str chunk is sent as UTF-8, as urllib3 sends it)."""
    for chunk in body:
        if isinstance(chunk, str): chunk = chunk.encode("utf-8")
        if chunk: yield chunk if isinstance(chunk, bytes) else bytes(chunk)


def timeoutConfig(connect: Any, read: Any, write: Any = None) -> TimeoutConfig:
    """The library's per-stage limits; tamamo has no pool stage, and no total limit here."""
    return TimeoutConfig(connect=connect, read=read, write=write)
