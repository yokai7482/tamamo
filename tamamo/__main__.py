"""A curl-like command line over tamamo: ``python -m tamamo [options] URL`` or the ``tamamo``
console script. The options carry curl's names where curl has the option; the request goes out
with a tamamo profile, so its TLS, HTTP/2, HTTP/3 and header fingerprint are the browser's or
the app's, not curl's. docs/cli.md lists the options, the differences from curl and the exit codes.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import mmap
import platform
import re
import sys
import time
from http import HTTPStatus
from os.path import basename
from typing import IO, Any, NoReturn
from urllib.parse import quote, urljoin, urlsplit

import tamamo

__all__ = ["main"]


class _Usage(Exception):
    """A command line that cannot run: curl's exit code 2."""


class _Fail(Exception):
    """A failed transfer with its curl exit code."""
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:  # curl's one-line usage error, not argparse's usage dump
        raise _Usage(message)


class _Ordered(argparse.Action):
    """Several options into one list of (const, value) in command-line order: curl joins -d,
    --data-binary, --json ... (and -F, --form-string) in the order they were given."""
    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any,
                 option_string: str | None = None) -> None:
        setattr(namespace, self.dest, [*(getattr(namespace, self.dest) or []), (self.const, values)])


def _parser() -> _Parser:
    # no abbreviations: curl has none, and --max would be ambiguous anyway
    p = _Parser(prog="tamamo", allow_abbrev=False,
                description="curl-like HTTP client that sends each request the way a browser or app profile does.",
                epilog="Options, differences from curl and exit codes: docs/cli.md")
    p.add_argument("url", nargs="?", help="the URL (http:// when it has no scheme, as curl)")
    c = p.add_argument_group("curl options")
    add = c.add_argument
    add("--url", dest="url_option", metavar="URL", help="the URL, as an option")
    add("-X", "--request", metavar="METHOD", help="request method (default GET; POST with a body; HEAD with -I)")
    add("-H", "--header", action="append", default=[], metavar="LINE",
        help='"Name: value" replaces the profile\'s header in place; "Name:" removes it; "Name;" sends it empty; '
             "@FILE reads one header per line")
    for flags, kind, text in ((("-d", "--data", "--data-ascii"), "ascii",
                               "body, several joined by &; @FILE / @- read a file / stdin without CR and LF"),
                              (("--data-raw",), "raw", "like -d, but @ is literal"),
                              (("--data-binary",), "binary", "like -d, but @FILE is sent unchanged"),
                              (("--data-urlencode",), "urlencode", "[NAME]=TEXT or [NAME]@FILE, percent-encoded"),
                              (("--json",), "json", "JSON body (like --data-binary) with Content-Type and Accept "
                                                    "application/json")):
        add(*flags, dest="data", action=_Ordered, const=kind, metavar="DATA", help=text)
    add("-F", "--form", dest="form", action=_Ordered, const="form", metavar="NAME=VALUE",
        help="multipart field: NAME=TEXT, NAME=@FILE[;type=T][;filename=F] (a file), NAME=<FILE (a field from a file)")
    add("--form-string", dest="form", action=_Ordered, const="string", metavar="NAME=VALUE",
        help="multipart field taken literally")
    add("-G", "--get", action="store_true", help="put the -d data into the URL query and send GET")
    add("-o", "--output", metavar="FILE", help="write the body to FILE (- = stdout)")
    add("-O", "--remote-name", action="store_true", help="write the body to the file named like the URL's last segment")
    add("-D", "--dump-header", metavar="FILE", help="write the response headers to FILE (- = stdout)")
    add("-i", "--include", action="store_true", help="output the response headers before the body")
    add("-I", "--head", action="store_true", help="send HEAD and output the headers only")
    add("-L", "--location", action="store_true", help="follow redirects (not followed by default, as curl)")
    add("--max-redirs", type=int, metavar="N", help="with -L: fail with exit 47 after more than N redirects")
    add("-x", "--proxy", metavar="URL", help='proxy URL (http:// when it has no scheme; "" = none, not the environment)')
    add("--noproxy", metavar="HOSTS", help="comma-separated hosts that bypass the proxy (* = all)")
    add("-k", "--insecure", action="store_true", help="do not verify the server's certificate")
    add("--cacert", metavar="FILE", help="PEM bundle of the CAs to trust instead of the system store")
    add("-E", "--cert", metavar="FILE", help="client certificate (PEM; with the key unless --key)")
    add("--key", metavar="FILE", help="unencrypted PEM private key of --cert")
    add("-m", "--max-time", type=float, metavar="SECONDS", help="limit for the whole transfer (0 = none)")
    add("--connect-timeout", type=float, metavar="SECONDS", help="limit for DNS + TCP + TLS (default 300)")
    add("--max-filesize", type=int, metavar="BYTES", help="fail with exit 63 on a larger (decoded) body")
    add("-A", "--user-agent", metavar="TEXT", help='User-Agent in place of the profile\'s ("" removes it)')
    add("-e", "--referer", metavar="URL", help="Referer header")
    add("-b", "--cookie", action="append", default=[], metavar="DATA|FILE",
        help='"name=value; ..." sent with the request, or a cookie file (Netscape or JSON) to start from')
    add("-c", "--cookie-jar", metavar="FILE", help="write the cookies to FILE (Netscape format) at the end")
    add("-u", "--user", metavar="USER[:PASSWORD]", help="Basic authentication (asks for the password without :)")
    add("--compressed", action="store_true", help="accepted for compatibility: tamamo always decodes the body")
    versions = c.add_mutually_exclusive_group()
    for flag, version in (("--http1.1", "1.1"), ("--http2", "2"), ("--http3", "3"), ("--http3-only", "3")):
        versions.add_argument(flag, dest="http_version", action="store_const", const=version,
                              help=f"require HTTP/{version} (the profile's own choice by default)")
    add("-s", "--silent", action="store_true", help="no error messages")
    add("-S", "--show-error", action="store_true", help="error messages even with -s")
    fail = c.add_mutually_exclusive_group()
    fail.add_argument("-f", "--fail", action="store_true", help="exit 22 without output on HTTP status >= 400")
    fail.add_argument("--fail-with-body", action="store_true", help="like -f, but output the body")
    add("-v", "--verbose", action="store_true", help="the request as sent and the response headers, to stderr")
    add("-w", "--write-out", metavar="FORMAT", help="print FORMAT after the transfer: %%{http_code}, %%{time_total} ... "
                                                     "(@FILE reads it)")
    add("--resolve", action="append", default=[], metavar="HOST:PORT:ADDR[,ADDR]",
        help="connect to ADDR for HOST (on every port)")
    add("--doh-url", metavar="URL", help="resolve names with this DNS-over-HTTPS server")
    t = p.add_argument_group("tamamo options")
    t.add_argument("-p", "--profile", metavar="NAME", help=f"browser or app profile (default {tamamo.Profiles.LATEST_CHROME})")
    t.add_argument("--list-profiles", action="store_true", help="print the profile names (-v adds the User-Agent)")
    t.add_argument("--describe", action="store_true", help="print what the profile sends, as JSON (no URL)")
    tcp = t.add_mutually_exclusive_group()
    tcp.add_argument("--tcp-fingerprint", action="store_true",
                     help="compare the TCP SYN with the profile's OS; a URL names a SYN echo server")
    tcp.add_argument("--tcp-fingerprint-json", action="store_true", help="the same report as JSON")
    t.add_argument("--tcp-syn", metavar="OS", help="send the TCP SYN of OS (profile, windows, macos, ios, linux, "
                                                  "android); Windows, WinDivert and administrator rights, see docs/tcp-syn.md")
    t.add_argument("-V", "--version", action="store_true", help="print the tamamo and native library versions")
    return p


def main(argv: list[str] | None = None) -> int:
    """Run the command line (``sys.argv[1:]`` by default); returns curl's exit code."""
    try:
        args = _parser().parse_args(argv)
        if args.version: return _version()
        if args.list_profiles: return _listProfiles(args.verbose)
        url = args.url_option or args.url
        if args.tcp_fingerprint or args.tcp_fingerprint_json:
            if args.describe: raise _Usage("--describe and --tcp-fingerprint are separate reports")
            return _tcpFingerprint(args, url)
        if args.describe:
            if url: raise _Usage("--describe connects to a local server only; drop the URL")
            return _describe(args)
        if not url: raise _Usage("no URL specified")
        return _Transfer(args, url).run()
    except _Usage as exc:
        _say(f"tamamo: {exc}\ntamamo: try 'tamamo --help' for more information")
        return 2
    except SystemExit as exc:  # --help
        return exc.code if isinstance(exc.code, int) else 0
    except KeyboardInterrupt:
        return 130


# -- output helpers ---------------------------------------------------------

def _say(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


def _stdout() -> IO[bytes]:
    """The binary stdout; text written before goes out first."""
    sys.stdout.flush()
    return sys.stdout.buffer


def _statusLine(r: tamamo.Response) -> str:
    version = r.http_version or "1.1"
    if version != "1.1": return f"HTTP/{version} {r.status_code}"
    # tamamo reports no reason phrase: the standard one
    try: return f"HTTP/1.1 {r.status_code} {HTTPStatus(r.status_code).phrase}"
    except ValueError: return f"HTTP/1.1 {r.status_code}"


def _headerLines(r: tamamo.Response) -> list[str]:
    lower = r.http_version in ("2", "3")  # the names as they went over the wire there
    return [_statusLine(r), *(f"{name.lower() if lower else name}: {value}"
                              for name, values in r.headers.items() for value in values)]


def _headerBlock(r: tamamo.Response) -> bytes:
    return ("\r\n".join(_headerLines(r)) + "\r\n\r\n").encode("utf-8", "replace")


def _hostPort(address: str | None) -> tuple[str, str]:
    if not address: return "", ""
    host, _, port = address.rpartition(":")
    return host.strip("[]"), port


# -- actions without a transfer -----------------------------------------------

def _goBuild(path: Any) -> dict[str, str]:
    """The Go toolchain and VCS stamp of the native library. It exports no version call, but Go
    embeds runtime/debug.BuildInfo after the "\\xff Go buildinf:" marker (inline strings since Go 1.18)."""
    try:
        with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as data:
            at = data.find(b"\xff Go buildinf:")
            if at < 0 or not data[at + 15] & 2: return {}
            pos, fields = at + 32, []
            for _ in range(2):  # the Go version, then the module info: varint-prefixed strings
                size = shift = 0
                while True:
                    byte = data[pos]; pos += 1
                    size |= (byte & 0x7F) << shift; shift += 7
                    if byte < 0x80: break
                fields.append(data[pos:pos + size].decode("utf-8", "replace")); pos += size
    except (OSError, ValueError, IndexError):
        return {}
    build = {"go": fields[0]}
    for line in fields[1].splitlines():
        kind, _, setting = line.partition("\t")
        key, _, value = setting.partition("=")
        if kind == "build": build.setdefault(key, value)
    return build


def _version() -> int:
    path = tamamo._libraryPath()
    lines = [f"tamamo {tamamo.__version__} (Python {platform.python_version()}, {platform.system()} {platform.machine()})"]
    if path.is_file():
        build = _goBuild(path)
        native = " ".join(filter(None, (build.get("go"), "/".join(filter(None, (build.get("GOOS"), build.get("GOARCH")))))))
        if build.get("vcs.revision"):
            native += f", git {build['vcs.revision'][:12]}" + (" (modified)" if build.get("vcs.modified") == "true" else "")
        lines.append(f"native library: {path} ({native or 'no build info'})")
    else:
        lines.append(f"native library: not found ({path})")
    lines.append(f"profiles: {len(tamamo.ALL_IDENTIFIERS)}, default {tamamo.Profiles.LATEST_CHROME}")
    _stdout().write(("\n".join(lines) + "\n").encode())
    return 0


def _listProfiles(verbose: bool) -> int:
    rows = (f"{name}\t{tamamo.default_headers(name).get('User-Agent', '')}" if verbose else name
            for name in tamamo.ALL_IDENTIFIERS)
    _stdout().write(("\n".join(rows) + "\n").encode())
    return 0


def _describe(args: argparse.Namespace) -> int:
    try:
        result = tamamo.describe(args.profile, headers=_headers(args, None) or None,
                                 http_version=args.http_version or "auto")
    except tamamo.TLSClientError as exc:
        return _report(args, _exitCode(exc), str(exc))
    except _Fail as exc:  # an unreadable -H @FILE
        return _report(args, exc.code, str(exc))
    _stdout().write(json.dumps(result, indent=2).encode() + b"\n")
    return 0


def _tcpFingerprint(args: argparse.Namespace, url: str | None) -> int:
    """The TCP/IP fingerprint report: what this host (or, with a URL, the SYN echo server)
    shows against the OS the profile claims. Without a URL nothing is sent."""
    from ._tcpfp import format_report
    echo = (url if "://" in url else "http://" + url) if url else None
    options = _Transfer(args, echo or "")._sessionOptions()
    try:
        result = tamamo.tcp_fingerprint(echo_url=echo, **options)
    except tamamo.TLSClientError as exc:
        return _report(args, _exitCode(exc), str(exc))
    except ValueError as exc:  # the echo server's reply
        return _report(args, 8, str(exc))  # CURLE_WEIRD_SERVER_REPLY
    if args.tcp_fingerprint_json: _stdout().write(json.dumps(result, indent=2).encode() + b"\n")
    else: _stdout().write(format_report(result).encode())
    return 0


def _report(args: argparse.Namespace, code: int, message: str) -> int:
    if code and (not args.silent or args.show_error): _say(f"tamamo: ({code}) {message}")
    return code


# -- request pieces ----------------------------------------------------------

def _readFile(path: str) -> bytes:
    try:
        if path == "-": return sys.stdin.buffer.read()
        with open(path, "rb") as fh: return fh.read()
    except OSError as exc:
        raise _Fail(26, f"Failed to read {path}: {exc.strerror or exc}") from exc


def _headerArgs(lines: list[str]) -> list[str]:
    out: list[str] = []
    for line in lines:
        if line.startswith("@"):  # curl 7.55: one header per line of a file
            out += [h for h in _readFile(line[1:]).decode("utf-8", "replace").splitlines() if h.strip()]
        else:
            out.append(line)
    return out


def _headers(args: argparse.Namespace, contentType: str | None, accept: str | None = None) -> tamamo.Headers:
    """The request headers: the -A/-e/-u/body defaults, then -H, which wins as in curl. A header the
    profile has keeps its position; None leaves the profile's header out."""
    headers = tamamo.Headers()
    if args.user_agent is not None: headers["User-Agent"] = args.user_agent or None
    if args.referer: headers["Referer"] = args.referer.removesuffix(";auto")
    if args.user is not None:
        user, colon, password = args.user.partition(":")
        if not colon: password = getpass.getpass(f"Enter host password for user '{user}':")
        headers["Authorization"] = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
    if contentType: headers["Content-Type"] = contentType
    if accept: headers["Accept"] = accept
    for line in _headerArgs(args.header):
        name, colon, value = line.partition(":")
        if colon: headers[name.strip()] = value.strip() or None  # "Name:" removes the header
        elif line.rstrip().endswith(";"): headers[line.rstrip()[:-1].strip()] = ""  # "Name;" sends it empty
        # a line with neither is ignored, as curl does
    return headers


def _dataPiece(kind: str, value: str) -> bytes:
    if kind == "urlencode":
        cut = value.find("=")
        if cut < 0: cut = value.find("@")
        name, mark, content = (value[:cut], value[cut], value[cut + 1:]) if cut >= 0 else ("", "", value)
        encoded = quote(_readFile(content) if mark == "@" else content.encode(), safe="")
        return (f"{name}={encoded}" if name else encoded).encode()
    if kind != "raw" and value.startswith("@"):
        data = _readFile(value[1:])
        # -d drops the line breaks of a file, as curl does; --data-binary and --json keep them
        return data.replace(b"\r", b"").replace(b"\n", b"") if kind == "ascii" else data
    return value.encode()


def _formValue(value: str) -> tuple[str, list[str]]:
    """curl's -F value and its ;type= / ;filename= / ;headers= / ;encoder= settings: a value in
    double quotes may hold ";" (a backslash escapes " and \\ in it); an unquoted one ends at the
    first ";" that starts a setting."""
    if value.startswith('"'):
        out, i = [], 1
        while i < len(value) and value[i] != '"':
            if value[i] == "\\" and i + 1 < len(value): i += 1
            out.append(value[i])
            i += 1
        rest = value[i + 1:]
        return "".join(out), rest[1:].split(";") if rest.startswith(";") else []
    setting = re.search(r";\s*(?:type|filename|headers|encoder)=", value, re.IGNORECASE)
    if not setting: return value, []
    return value[:setting.start()], value[setting.start() + 1:].split(";")


def _formPart(kind: str, spec: str) -> tuple[str, tuple[Any, ...]]:
    name, eq, value = spec.partition("=")
    if not eq: raise _Usage(f"Illegally formatted input field: {spec!r}")
    if kind == "string": return name, (None, value)
    source = value[:1] if value[:1] in ("@", "<") else ""
    text, params = _formValue(value[len(source):])
    contentType = fileName = None
    for param in params:
        key, _, setting = param.partition("=")
        if key.strip().lower() == "type": contentType = setting.strip()
        elif key.strip().lower() == "filename": fileName = setting.strip().strip('"')
    if not source:  # a text field: curl sends its type= and filename= too
        return name, (fileName, text.encode(), contentType) if contentType else (fileName, text.encode())
    content = _readFile(text)
    if source == "<": return name, (fileName, content, contentType) if contentType else (fileName, content)
    fileName = fileName or basename(text)
    # without type= the multipart encoder guesses it from the file name, as curl does
    return name, (fileName, content, contentType) if contentType else (fileName, content)


def _resolveMap(entries: list[str]) -> dict[str, list[str]]:
    """curl's HOST:PORT:ADDR[,ADDR...] entries as tamamo's resolve= map, which names hosts only:
    the port is checked but the addresses serve every port."""
    out: dict[str, list[str]] = {}
    for entry in entries:
        parts = entry.lstrip("+").split(":", 2)
        if entry.startswith("-") or len(parts) != 3 or not parts[1].isdigit() or not parts[2].strip():
            raise _Usage(f"--resolve {entry!r}: expected HOST:PORT:ADDRESS[,ADDRESS...]")
        out.setdefault(parts[0], []).extend(a.strip() for a in parts[2].split(",") if a.strip())
    return out


def _finalMethod(method: str, history: list[tamamo.Response]) -> str:
    """The method of the last hop: the Fetch standard's redirect rules, which tamamo follows."""
    for hop in history:
        if hop.status_code == 303 and method != "HEAD" or hop.status_code in (301, 302) and method == "POST":
            method = "GET"
    return method


def _exitCode(exc: BaseException) -> int:
    """curl's exit code for a tamamo exception. tamamo's classes are coarser than curl's codes in
    two places, settled by the Go error text: proxy failures (5/7/97) and TLS failures (35/60)."""
    detail = str(getattr(exc, "detail", "") or exc).lower()
    if isinstance(exc, tamamo.SessionConfigurationError): return 2  # CURLE_FAILED_INIT
    if isinstance(exc, tamamo.TooManyRedirects): return 47
    if isinstance(exc, tamamo.Timeout): return 28  # ConnectTimeout too: checked before ConnectError
    if isinstance(exc, tamamo.ProxyError): return 5 if "lookup " in detail else 7 if "dial " in detail else 97
    if isinstance(exc, tamamo.TLSError): return 60 if "x509" in detail or "verify" in detail else 35
    if isinstance(exc, tamamo.ProtocolError): return 1
    if isinstance(exc, tamamo.ConnectError): return 6 if exc.kind == "dns" else 7
    if isinstance(exc, tamamo.ConnectionClosed): return {"body": 18, "read": 52}.get(exc.stage or "", 56)
    if isinstance(exc, tamamo.ResponseTooLarge): return 63
    if isinstance(exc, tamamo.RequestCancelled): return 42
    if isinstance(exc, tamamo.InvalidRequestError):
        if exc.kind == "configuration": return 2
        return 1 if "scheme" in detail else 3 if "url" in detail else 43
    return 56 if isinstance(exc, tamamo.RequestError) else 2  # else: the native library cannot load


# -- the transfer --------------------------------------------------------------

_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\"}


class _Transfer:
    """One curl-like transfer: the request built from the options, the response written to
    stdout or a file, then -c and -w whatever happened, then the error line."""

    def __init__(self, args: argparse.Namespace, url: str) -> None:
        self.args = args
        self.url = url if "://" in url else "http://" + url  # curl's default scheme
        self.profile = args.profile or tamamo.Profiles.LATEST_CHROME
        self.response: tamamo.Response | None = None
        self.cookies: dict[str, str] = {}
        self.size, self.code, self.error = 0, 0, ""
        self.started = self.ended = time.monotonic()

    def run(self) -> int:
        args, session = self.args, None
        try:
            method, url, headers, data, files = self._request()
            session = tamamo.Session(**self._sessionOptions())
            self.profile = session.client_identifier
            self._loadCookies(session)
            if args.verbose: _say(f"* {method} {url} as {self.profile}")
            self.started = time.monotonic()
            self._exchange(session, method, url, headers, data, files)
        except tamamo.TLSClientError as exc:
            self.code, self.error = _exitCode(exc), str(exc)
        except _Fail as exc:
            self.code, self.error = exc.code, str(exc)
        finally:
            self.ended = time.monotonic()
            if session is not None:
                self._saveCookies(session)
                session.close()
        if args.write_out: self._writeOut()
        return _report(args, self.code, self.error)

    def _request(self) -> tuple[str, str, tamamo.Headers, bytes | None, list[Any] | None]:
        args, url = self.args, self.url
        pieces, forms = args.data or [], args.form or []
        if forms and (pieces or args.get):
            raise _Usage("You can only select one HTTP request method! (-F/--form with -d/--data or -G/--get)")
        if args.head and pieces and not args.get:
            raise _Usage("You can only select one HTTP request method! (-I/--head with -d/--data)")
        if args.key and not args.cert: raise _Usage("--key needs --cert")
        data: bytes | None = None
        files = [_formPart(kind, spec) for kind, spec in forms] or None
        contentType = accept = None
        if pieces:
            jsonBody = any(kind == "json" for kind, _ in pieces)
            data = (b"" if all(kind == "json" for kind, _ in pieces) else b"&").join(_dataPiece(*p) for p in pieces)
            if args.get:  # -G: the data becomes the query, before any fragment
                base, hash_, fragment = url.partition("#")
                url = base + ("&" if "?" in base else "?") + data.decode("utf-8", "replace") + hash_ + fragment
                data = None
            else:
                contentType = "application/json" if jsonBody else "application/x-www-form-urlencoded"
                accept = "application/json" if jsonBody else None
        method = "HEAD" if args.head else "POST" if data is not None or files else "GET"
        return args.request or method, url, _headers(args, contentType, accept), data, files

    def _sessionOptions(self) -> dict[str, Any]:
        args = self.args
        # curl has no total limit by default, but 300 s for connecting
        options: dict[str, Any] = {
            "client_identifier": args.profile, "http_version": args.http_version or "auto",
            "timeout": tamamo.TimeoutConfig(total=args.max_time or None, connect=args.connect_timeout or 300.0),
            "verify": False if args.insecure else args.cacert or True}
        if args.proxy is not None:
            options["proxy"] = args.proxy if args.proxy == "" or "://" in args.proxy else "http://" + args.proxy
        if args.noproxy is not None: options["no_proxy"] = args.noproxy
        if args.cert: options["cert"] = (args.cert, args.key) if args.key else args.cert
        if args.resolve: options["resolve"] = _resolveMap(args.resolve)
        if args.doh_url: options["dns"] = args.doh_url
        if args.tcp_syn is not None: options["tcp_syn"] = args.tcp_syn  # "" too: refused, not left out
        if args.max_filesize: options["max_content_size"] = args.max_filesize
        return options

    def _loadCookies(self, session: tamamo.Session) -> None:
        for value in self.args.cookie:
            if "=" in value:  # curl: a "name=value; ..." string; without '=' it names a file
                for pair in value.split(";"):
                    name, eq, setting = pair.strip().partition("=")
                    if name and eq: self.cookies[name] = setting
                continue
            try: session.cookies.load_file(value)
            except FileNotFoundError: pass  # curl starts from an empty jar: -b jar -c jar on a first run
            except (OSError, ValueError) as exc: self._warn(f"cannot read cookies from {value}: {exc}")

    def _saveCookies(self, session: tamamo.Session) -> None:
        jar = self.args.cookie_jar
        if not jar: return
        try:
            if jar == "-": _stdout().write(str(session.cookies.export(format="netscape")).encode())
            else: session.cookies.save(jar, format="netscape")
        except (OSError, ValueError) as exc:
            self._warn(f"failed to save cookies in {jar}: {exc}")

    def _warn(self, message: str) -> None:
        if not self.args.silent: _say(f"tamamo: warning: {message}")

    def _exchange(self, session: tamamo.Session, method: str, url: str, headers: tamamo.Headers,
                  data: bytes | None, files: list[Any] | None) -> None:
        args = self.args
        limit = args.max_redirs if args.location and args.max_redirs is not None and args.max_redirs >= 0 else None
        # tamamo follows redirects in the native layer (fixed limit 20): --max-redirs is checked on the
        # chain it followed, except 0, which does not follow at all
        r = self.response = session.request(method, url, headers=headers, data=data, files=files,
                                            cookies=self.cookies or None, stream=True,
                                            allow_redirects=bool(args.location) and limit != 0)
        with r:
            if args.verbose: self._verbose(r, method)
            if limit is not None and len(r.history) + r.is_redirect > limit:
                raise _Fail(47, f"Maximum ({limit}) redirects followed")
            failed = (args.fail or args.fail_with_body) and r.status_code >= 400
            if failed and not args.fail_with_body: raise _Fail(22, f"The requested URL returned error: {r.status_code}")
            self._output(r, method)
            if failed: raise _Fail(22, f"The requested URL returned error: {r.status_code}")

    def _output(self, r: tamamo.Response, method: str) -> None:
        args = self.args
        headers = b"".join(_headerBlock(hop) for hop in [*r.history, r])  # every hop, as curl -i -L
        target = args.output or (self._remoteName() if args.remote_name else None)
        out: IO[bytes] | None = None
        try:
            if args.dump_header:
                if args.dump_header == "-": _stdout().write(headers)
                else:
                    with open(args.dump_header, "wb") as fh: fh.write(headers)
            out = open(target, "wb") if target and target != "-" else _stdout()
            if args.include or args.head: out.write(headers)
            if not (args.head or method.upper() == "HEAD"):
                deadline = self.started + args.max_time if args.max_time else None
                # stream=True: tamamo's total limit ends with the headers; the body is held to it here
                for chunk in r.iter_bytes():
                    out.write(chunk)
                    self.size += len(chunk)
                    if deadline is not None and time.monotonic() > deadline:
                        raise _Fail(28, f"Operation timed out after {(time.monotonic() - self.started) * 1000:.0f} "
                                        f"milliseconds with {self.size} bytes received")
            out.flush()
        except tamamo.TLSClientError:
            raise
        except OSError as exc:  # after tamamo's errors: ConnectError and Timeout are OSErrors too
            raise _Fail(23, f"Failure writing output to destination: {exc}") from exc
        finally:
            if out is not None and target and target != "-": out.close()

    def _remoteName(self) -> str:
        name = urlsplit(self.url).path.rsplit("/", 1)[-1]  # not percent-decoded, as curl
        if not name: raise _Fail(23, "Remote file name has no length")
        return name

    def _verbose(self, r: tamamo.Response, method: str) -> None:
        lines: list[str] = []
        for hop, after in zip(r.history, [*r.history[1:], r]):
            lines += [f"* Redirect hop {hop.url} (tamamo reports the request headers of the last hop only)",
                      *(f"< {line}" for line in _headerLines(hop)), "<", f"* Following the redirect to {after.url}"]
        info, fp = r.connection_info or {}, r.fingerprint or {}
        if info.get("remote_address"):
            lines.append(f"* Connected to {urlsplit(r.url).hostname} ({info['remote_address']})"
                         + (", reused connection" if info.get("connection_reused") else ""))
        if info.get("tls_version"):
            lines.append(f"* TLS {info['tls_version']}, cipher {info.get('tls_cipher')}, "
                         f"ALPN {info.get('alpn_negotiated') or 'none'}" + (", resumed" if info.get("tls_resumed") else ""))
            if fp.get("ja4"): lines.append(f"* JA4 {fp['ja4']}, JA3 hash {fp.get('ja3_hash_md5')}")
        if r.http_version == "2" and fp.get("akamai_fingerprint"):
            lines.append(f"* HTTP/2 fingerprint {fp['akamai_fingerprint']}")
        if r.http_version == "1.1":  # HTTP/2 and HTTP/3 carry the request line in the pseudo-headers below
            parts = urlsplit(r.url)
            lines.append(f"> {_finalMethod(method.upper(), r.history)} {parts.path or '/'}"
                         + (f"?{parts.query}" if parts.query else "") + " HTTP/1.1")
        lines += [*(f"> {name}: {value}" for name, value in fp.get("request_headers") or []), ">",
                  *(f"< {line}" for line in _headerLines(r)), "<"]
        _say("\n".join(lines))

    def _variables(self) -> dict[str, str]:
        r = self.response
        info = (r.connection_info if r is not None else None) or {}
        timings = info.get("timings") or {}
        remoteIp, remotePort = _hostPort(info.get("remote_address"))
        localIp, localPort = _hostPort(info.get("local_address"))
        effective = r.url if r is not None else self.url
        code = f"{r.status_code:03d}" if r is not None else "000"
        redirect = urljoin(r.url, r["Location"]) if r is not None and r.is_redirect else ""
        return {"http_code": code, "response_code": code, "http_version": r.http_version if r is not None else "0",
                "url_effective": effective, "url": self.url, "scheme": urlsplit(effective).scheme.upper(),
                "num_redirects": str(len(r.history)) if r is not None else "0", "redirect_url": redirect,
                "content_type": r["Content-Type"] if r is not None and "content-type" in map(str.lower, r.headers) else "",
                "size_download": str(self.size), "time_total": f"{self.ended - self.started:.6f}",
                "time_connect": f"{timings.get('connect') or 0:.6f}",
                "time_starttransfer": f"{timings.get('first_byte') or 0:.6f}",
                "remote_ip": remoteIp, "remote_port": remotePort, "local_ip": localIp, "local_port": localPort,
                "exitcode": str(self.code), "errormsg": self.error, "profile": self.profile,
                "ja4": str(((r.fingerprint or {}).get("ja4") if r is not None and info.get("tls_version") else "") or "")}

    def _writeOut(self) -> None:
        fmt = self.args.write_out
        if fmt.startswith("@"):
            try: fmt = _readFile(fmt[1:]).decode("utf-8", "replace")
            except _Fail as exc: return self._warn(str(exc))
        variables, out, i = self._variables(), [], 0
        r = self.response
        while i < len(fmt):
            if fmt.startswith("%{header{", i) and fmt.find("}}", i) > 0:  # curl 7.84: %{header{name}}
                end = fmt.find("}}", i)
                name = fmt[i + 9:end].lower()
                out.append(", ".join(v for k, vs in (r.headers.items() if r is not None else ()) if k.lower() == name
                                     for v in vs))
                i = end + 2
            elif fmt.startswith("%{", i) and fmt.find("}", i) > 0:
                end = fmt.find("}", i)
                name = fmt[i + 2:end]
                if name in variables: out.append(variables[name])
                else: self._warn(f"unknown --write-out variable: '{name}'")
                i = end + 1
            elif fmt.startswith("%%", i): out.append("%"); i += 2
            elif fmt[i] == "\\" and fmt[i + 1:i + 2] in _ESCAPES: out.append(_ESCAPES[fmt[i + 1]]); i += 2
            else: out.append(fmt[i]); i += 1
        try: _stdout().write("".join(out).encode("utf-8", "replace")); _stdout().flush()
        except OSError: pass  # stdout gone: the exit code already tells


if __name__ == "__main__":
    sys.exit(main())
