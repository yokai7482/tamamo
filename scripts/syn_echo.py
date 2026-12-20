"""Echo the TCP SYN of every client: an HTTP (and optionally HTTPS) server for a Linux VPS.

Each reply is JSON with the client's address, the SYN the kernel saved for the
connection (raw hex and parsed: TTL, DF, IP ID, ECN, window, TCP options in wire order,
MSS, window scale, timestamps, p0f-style layout and signature, JA4T) and the request's
User-Agent. tamamo.tcp_fingerprint(echo_url=...) and `tamamo --tcp-fingerprint URL`
read it to compare the SYN with the OS a profile claims.

  python3 syn_echo.py [--host ADDRESS] [--port 8080] [--tls-port 8443 --cert FILE --key FILE]

  --host      address to bind (default 0.0.0.0; "::" for IPv6 and IPv4)
  --port      HTTP port (default 8080; 0 = no HTTP listener)
  --tls-port  HTTPS port (needs --cert and --key, a PEM certificate chain and key)

Then, from the client machine:

  tamamo --tcp-fingerprint -p chrome_160 http://VPS:8080/
  python -c "import tamamo; print(tamamo.tcp_fingerprint('chrome_160', echo_url='http://VPS:8080/'))"

How it works: the listening socket sets TCP_SAVE_SYN (Linux 4.2+, no root needed); for
each accepted connection getsockopt(TCP_SAVED_SYN) returns the IP and TCP headers of the
client's SYN exactly as they arrived. The kernel keeps one SYN per connection, so every
request on a kept-alive connection reports the same SYN. Linux only: other systems have
no saved-SYN socket option and the script refuses to start there.

Standard library only. The SYN parser is tamamo/_tcpfp.py, loaded by path: from the
repository next to this script, from an installed tamamo package (its __init__ is not
run), or from a copy of _tcpfp.py placed next to this file (copy both files to the VPS).

Open the ports in the VPS firewall. Anyone who can reach the server can read their own
SYN from it; it stores nothing. It serves at most 64 connections at a time (more are
closed at once) and closes each connection 10 seconds after it was accepted.
"""
from __future__ import annotations

import argparse
import errno
import importlib.util
import json
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType
from typing import Any, Callable

TCP_SAVE_SYN = 27  # include/uapi/linux/tcp.h
TCP_SAVED_SYN = 28
SAVED_SYN_SIZE = 512  # IPv4/IPv6 + TCP headers with options fit easily
SAVED_SYN_RETRY = (4096, 65535)  # IPv6 extension headers can make it larger: EINVAL, then these
MAX_CONNECTIONS = 64  # connections served at a time; more are closed at once
CONNECTION_DEADLINE = 10.0  # seconds a connection may stay open in total, however active

SynProvider = Callable[[socket.socket], bytes]


def load_parser() -> ModuleType:
    """tamamo/_tcpfp.py (standard library only), found by path."""
    here = Path(__file__).resolve().parent
    candidates = [here.parent / "tamamo" / "_tcpfp.py", here / "_tcpfp.py"]
    try:
        spec = importlib.util.find_spec("tamamo")  # finds the package without running it
        if spec and spec.submodule_search_locations:
            candidates += [Path(p) / "_tcpfp.py" for p in spec.submodule_search_locations]
    except (ImportError, ValueError): pass
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location("tamamo_tcpfp", path)
            assert spec is not None and spec.loader is not None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise SystemExit("syn_echo.py: tamamo/_tcpfp.py not found; copy it next to this script")


def saved_syn(conn: socket.socket) -> bytes:
    """The client's SYN (IP + TCP headers) the kernel saved for this connection. The kernel
    answers EINVAL, keeping the SYN, when the buffer is too small for it: then a larger one."""
    for size in (SAVED_SYN_SIZE, *SAVED_SYN_RETRY):
        try: return conn.getsockopt(socket.IPPROTO_TCP, TCP_SAVED_SYN, size)
        except OSError as exc:
            if exc.errno != errno.EINVAL or size == SAVED_SYN_RETRY[-1]: raise
    raise AssertionError("unreachable")


class EchoServer(ThreadingHTTPServer):
    """An HTTP server that reads the saved SYN of each connection before serving it."""
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], *, parser: ModuleType, syn_provider: SynProvider | None = None,
                 tls: ssl.SSLContext | None = None) -> None:
        self.parser = parser
        self.syn_provider = syn_provider or saved_syn
        self.save_syn = syn_provider is None  # injected providers (tests) need no socket option
        self.tls = tls
        self.syns: dict[socket.socket, tuple[bytes | None, str | None]] = {}
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        if ":" in address[0]: self.address_family = socket.AF_INET6
        super().__init__(address, EchoHandler)

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:  # "::" takes IPv4 clients too
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        if self.save_syn: self.socket.setsockopt(socket.IPPROTO_TCP, TCP_SAVE_SYN, 1)
        super().server_bind()

    def get_request(self) -> tuple[Any, Any]:
        conn, address = self.socket.accept()
        try: syn, error = self.syn_provider(conn), None
        except OSError as exc: syn, error = None, f"no saved SYN: {exc}"
        if self.tls is not None:  # the handshake runs on the first read, in the handler's thread
            conn = self.tls.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
        with self.lock: self.syns[conn] = (syn, error)
        return conn, address

    def process_request(self, request: Any, client_address: Any) -> None:
        """One thread per connection, at most MAX_CONNECTIONS at a time: a client over the
        limit is closed at once instead of holding one more thread."""
        if not self.slots.acquire(blocking=False):
            sys.stderr.write(f"{client_address[0]} refused: {MAX_CONNECTIONS} connections already open\n")
            self.shutdown_request(request)
            return
        try: super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        # the connection's deadline: whatever the client sends (or trickles, a byte at a
        # time), the socket is shut down CONNECTION_DEADLINE seconds after it was accepted
        timer = threading.Timer(CONNECTION_DEADLINE, _cutOff, (request,))
        timer.daemon = True
        timer.start()
        try: super().process_request_thread(request, client_address)
        finally:
            timer.cancel()
            self.slots.release()

    def shutdown_request(self, request: Any) -> None:
        with self.lock: self.syns.pop(request, None)
        super().shutdown_request(request)

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A client that resets, times out, or fails the TLS handshake is not an error of the
        server: one line instead of a traceback."""
        error = sys.exc_info()[1]
        if isinstance(error, OSError):  # ConnectionResetError, TimeoutError, ssl.SSLError
            sys.stderr.write(f"{client_address[0]} connection error: {error}\n")
        else:
            super().handle_error(request, client_address)


def _cutOff(conn: socket.socket) -> None:
    """Shut a connection down from another thread: the handler's next read or write fails."""
    try: socket.socket.shutdown(conn, socket.SHUT_RDWR)  # the TCP socket, under any TLS layer
    except OSError: pass


class EchoHandler(BaseHTTPRequestHandler):
    server: EchoServer
    protocol_version = "HTTP/1.1"
    server_version = "syn_echo"
    timeout = CONNECTION_DEADLINE  # per read; the whole connection has the same deadline

    def version_string(self) -> str:
        return self.server_version  # no Python version in the Server header

    def do_GET(self) -> None:
        self._echo(body=True)

    def do_HEAD(self) -> None:
        self._echo(body=False)

    def _echo(self, body: bool) -> None:
        self.report = echo_document(self.server, self.request, self.client_address, self.headers.get("User-Agent"))
        data = json.dumps(self.report, indent=2).encode() + b"\n"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body: self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:
        syn = getattr(self, "report", {}).get("syn") or {}
        sys.stderr.write(f"{self.address_string()} {format % args} ja4t={syn.get('ja4t')} ttl={syn.get('ttl')}\n")


def echo_document(server: EchoServer, conn: Any, address: Any, user_agent: str | None) -> dict[str, Any]:
    """The JSON reply for one request on ``conn``."""
    with server.lock: raw, error = server.syns.get(conn, (None, "no saved SYN for this connection"))
    out: dict[str, Any] = {"format": server.parser.ECHO_FORMAT, "version": server.parser.ECHO_VERSION,
                           "client": f"{address[0]}:{address[1]}", "user_agent": user_agent,
                           "syn_hex": raw.hex() if raw else None, "syn": None, "error": error}
    if raw:
        try: out["syn"] = server.parser.parse_syn(raw)
        except ValueError as exc: out["error"] = f"unparsable SYN: {exc}"
    elif raw is not None:
        out["error"] = ("the kernel saved no SYN: TCP_SAVE_SYN was not set when the SYN came, or the connection "
                        "was accepted with a SYN cookie (a full listen queue, net.ipv4.tcp_syncookies), which "
                        "keeps no SYN")
    return out


def make_server(host: str, port: int, *, syn_provider: SynProvider | None = None,
                cert: str | None = None, key: str | None = None) -> EchoServer:
    """An echo server on (host, port), HTTPS when ``cert`` is given. Without
    ``syn_provider`` it reads the kernel's saved SYN, which needs Linux."""
    if syn_provider is None and not sys.platform.startswith("linux"):
        raise SystemExit(f"syn_echo.py needs Linux (TCP_SAVED_SYN); this is {sys.platform}")
    tls = None
    if cert:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        tls.set_alpn_protocols(["http/1.1"])
    return EchoServer((host, port), parser=load_parser(), syn_provider=syn_provider, tls=tls)


def listen_url(server: EchoServer, host: str) -> str:
    """The URL a server listens on, an IPv6 address in brackets (http://[::]:8080/)."""
    return f"{'https' if server.tls else 'http'}://{f'[{host}]' if ':' in host else host}:{server.server_address[1]}/"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Echo each client's TCP SYN as JSON (Linux).")
    parser.add_argument("--host", default="0.0.0.0", help="address to bind (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8080, help="HTTP port (default 8080; 0 = none)")
    parser.add_argument("--tls-port", type=int, default=0, help="HTTPS port (needs --cert and --key)")
    parser.add_argument("--cert", help="PEM certificate chain for HTTPS")
    parser.add_argument("--key", help="PEM private key for HTTPS")
    args = parser.parse_args(argv)
    if not sys.platform.startswith("linux"):
        print(f"syn_echo.py needs Linux: the saved SYN (TCP_SAVE_SYN) is a Linux socket option; this is "
              f"{sys.platform}", file=sys.stderr)
        return 2
    if args.tls_port and not (args.cert and args.key): parser.error("--tls-port needs --cert and --key")
    if not args.port and not args.tls_port: parser.error("nothing to listen on: give --port or --tls-port")
    servers = []
    if args.port: servers.append(make_server(args.host, args.port))
    if args.tls_port: servers.append(make_server(args.host, args.tls_port, cert=args.cert, key=args.key))
    for server in servers:
        print(f"syn_echo: {listen_url(server, args.host)}", file=sys.stderr)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
    for t in threads: t.start()
    try:
        for t in threads: t.join()
    except KeyboardInterrupt: pass
    finally:
        for s in servers: s.shutdown(); s.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
