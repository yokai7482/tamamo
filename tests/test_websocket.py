"""WebSocket: the opening handshake of each family (headers and order, ALPN, the
Firefox redial after HTTP/2), frames with and without permessage-deflate, pings,
closing from either side, refused handshakes, and the async receive queue, against a
small WebSocket server in this file."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import socket
import ssl
import struct
import tempfile
import threading
import time
import zlib

import pytest

import tamamo
from tamamo import AsyncSession, Session, WebSocketClosed, WebSocketError, WebSocketHandshakeError
from test_wire import _PEM, parse_hello

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


@pytest.fixture(scope="module")
def native():
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    return True


class WsServer:
    """Echo server. tls: wss with the test certificate; alpn: the server's ALPN list
    (a connection that selects h2 is closed, as a server would refuse it here).
    Records the ClientHello, the request head, and every frame received."""

    def __init__(self, tls: bool = False, alpn: list[str] | None = None, deflate: bool = True,
                 status: int = 101, protocol: str | None = None):
        self.deflate, self.status, self.protocol = deflate, status, protocol
        self.ctx = None
        if tls:
            fd, pem = tempfile.mkstemp(suffix=".pem")
            with os.fdopen(fd, "w") as fh: fh.write(_PEM)
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.load_cert_chain(pem)
            self.ctx.set_alpn_protocols(alpn or ["http/1.1"])
        self.hellos: list[dict] = []
        self.heads: list[list[tuple[str, str]]] = []
        self.frames: list[tuple[int, int, bytes]] = []  # (rsv bits, opcode, payload as sent)
        self.closes: list[bytes] = []
        self.done = threading.Event()
        self.sock = socket.socket(); self.sock.bind(("127.0.0.1", 0)); self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def url(self, path: str = "/ws") -> str:
        return f"{'wss' if self.ctx else 'ws'}://localhost:{self.port}{path}"

    def close(self) -> None:
        self.sock.close()

    def _accept(self) -> None:
        while True:
            try: conn, _ = self.sock.accept()
            except OSError: return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            if self.ctx:
                conn.settimeout(5)
                head = conn.recv(5, socket.MSG_PEEK)
                rec = b""
                while len(rec) < 5 + int.from_bytes(head[3:5], "big"):
                    rec = conn.recv(5 + int.from_bytes(head[3:5], "big"), socket.MSG_PEEK)
                self.hellos.append(parse_hello(rec))
                conn = self.ctx.wrap_socket(conn, server_side=True)
                if conn.selected_alpn_protocol() == "h2":
                    conn.close(); return
            buf = b""
            while b"\r\n\r\n" not in buf:
                data = conn.recv(65536)
                if not data: return
                buf += data
            raw, buf = buf.split(b"\r\n\r\n", 1)
            lines = raw.decode("latin-1").split("\r\n")
            headers = [tuple(line.split(": ", 1)) for line in lines[1:]]
            self.heads.append(headers)
            low = {k.lower(): v for k, v in headers}
            if self.status != 101:
                body = b"go away"
                conn.sendall(f"HTTP/1.1 {self.status} Forbidden\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
                return
            accept = base64.b64encode(hashlib.sha1(low["sec-websocket-key"].encode() + GUID).digest()).decode()
            resp = ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\nSet-Cookie: ws=1; Path=/\r\n")
            deflate = self.deflate and "permessage-deflate" in low.get("sec-websocket-extensions", "")
            if deflate: resp += "Sec-WebSocket-Extensions: permessage-deflate\r\n"
            if self.protocol: resp += f"Sec-WebSocket-Protocol: {self.protocol}\r\n"
            conn.sendall((resp + "\r\n").encode())
            self._frames(conn, bytearray(buf), deflate)
        except (OSError, ssl.SSLError):
            pass
        finally:
            self.done.set()
            try: conn.close()
            except OSError: pass

    @staticmethod
    def _send(conn, opcode: int, payload: bytes, rsv1: bool = False) -> None:
        b0 = 0x80 | (0x40 if rsv1 else 0) | opcode
        n = len(payload)
        if n < 126: head = bytes([b0, n])
        elif n < 65536: head = bytes([b0, 126]) + struct.pack("!H", n)
        else: head = bytes([b0, 127]) + struct.pack("!Q", n)
        conn.sendall(head + payload)

    def _frames(self, conn, buf: bytearray, deflate: bool) -> None:
        inflater = zlib.decompressobj(-15)
        while True:
            while len(buf) >= 2:
                b0, b1 = buf[0], buf[1]
                n, p = b1 & 0x7F, 2
                if n == 126:
                    if len(buf) < 4: break
                    n, p = struct.unpack("!H", buf[2:4])[0], 4
                elif n == 127:
                    if len(buf) < 10: break
                    n, p = struct.unpack("!Q", buf[2:10])[0], 10
                assert b1 & 0x80, "a client frame must be masked"
                if len(buf) < p + 4 + n: break
                mask = buf[p:p + 4]
                payload = bytes(c ^ mask[i % 4] for i, c in enumerate(buf[p + 4:p + 4 + n]))
                del buf[:p + 4 + n]
                rsv, opcode = (b0 >> 4) & 7, b0 & 0x0F
                self.frames.append((rsv, opcode, payload))
                if opcode == 8:
                    self.closes.append(payload)
                    self._send(conn, 8, payload[:2])
                    return
                if opcode == 9:
                    self._send(conn, 10, payload); continue
                if opcode == 10: continue
                data = inflater.decompress(payload + b"\x00\x00\xff\xff") if rsv & 4 else payload
                if data == b"close-me":
                    self._send(conn, 8, struct.pack("!H", 4001) + b"bye"); continue
                if data == b"ping-me":
                    self._send(conn, 9, b"srv"); continue
                if data == b"bad-utf8":
                    self._send(conn, 1, b"\xff\xfe"); continue
                self._send(conn, opcode, data)  # echo, uncompressed
            chunk = conn.recv(65536)
            if not chunk: return
            buf += chunk


CHROME = ["Host", "Connection", "Pragma", "Cache-Control", "User-Agent", "Upgrade", "Origin",
          "Sec-WebSocket-Version", "Accept-Encoding", "Accept-Language", "Cookie", "Sec-WebSocket-Key",
          "Sec-WebSocket-Extensions", "Sec-WebSocket-Protocol"]
FIREFOX = ["Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Sec-WebSocket-Version",
           "Origin", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions", "Sec-WebSocket-Key", "Connection",
           "Cookie", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Pragma", "Cache-Control", "Upgrade"]
OKHTTP = ["X-Token", "Upgrade", "Connection", "Sec-WebSocket-Key", "Sec-WebSocket-Version",
          "Sec-WebSocket-Extensions", "Host", "Accept-Encoding", "Cookie", "User-Agent"]


@pytest.mark.parametrize("ident,order,offer", [
    ("chrome_160", CHROME, "permessage-deflate; client_max_window_bits"),
    ("firefox_162", FIREFOX, "permessage-deflate"),
])
def test_handshake_is_the_browsers(native, ident, order, offer):
    srv = WsServer(tls=True, protocol="chat")
    try:
        with Session(client_identifier=ident, verify=False, timeout=5) as s:
            s.cookies.set("sid", "abc", domain="localhost")
            with s.ws_connect(srv.url(), subprotocols=["chat", "x"], headers={"Authorization": "t"}) as ws:
                assert ws.subprotocol == "chat" and ws.extensions == "permessage-deflate"
                assert ws.response.status_code == 101
            assert s.cookies.get("ws") == "1"  # Set-Cookie of the 101 goes into the jar
        head = srv.heads[-1]
        assert [k for k, _ in head] == order + ["Authorization"]
        values = dict(head)
        assert values["Sec-WebSocket-Extensions"] == offer
        assert values["Origin"] == f"https://localhost:{srv.port}"
        assert values["Cookie"] == "sid=abc" and values["Sec-WebSocket-Protocol"] == "chat, x"
        assert not any(k.lower().startswith("sec-ch-ua") for k, _ in head)
        if ident.startswith("firefox"):
            assert values["Sec-Fetch-Mode"] == "websocket" and values["Sec-Fetch-Site"] == "same-origin"
        hello = srv.hellos[-1]
        assert hello["alpn_list"] == ["http/1.1"] if ident.startswith("chrome") else "h2" in hello["alpn_list"]
        assert 17513 not in hello["exts"] and 17613 not in hello["exts"]  # no ALPS without h2
    finally:
        srv.close()


def test_firefox_redials_http1_after_h2(native):
    srv = WsServer(tls=True, alpn=["h2", "http/1.1"])
    try:
        with Session(client_identifier="firefox_162", verify=False, timeout=5) as s:
            with s.ws_connect(srv.url()) as ws:
                ws.send("hi"); assert ws.recv(timeout=5) == "hi"
        first, second = srv.hellos[-2:]
        assert "h2" in first["alpn_list"] and second["alpn_list"] == ["http/1.1"]
        assert 27 in first["exts"] and 27 not in second["exts"]  # no compress_certificate
    finally:
        srv.close()


def test_okhttp_handshake(native):
    srv = WsServer()
    try:
        with Session(client_identifier="okhttp4_android_7", timeout=5) as s:
            with s.ws_connect(srv.url(), headers={"X-Token": "t"}):
                pass
        head = srv.heads[-1]
        assert [k for k, _ in head] == [k for k in OKHTTP if k != "Cookie"]
        assert dict(head)["User-Agent"] == "okhttp/4.12.0"
    finally:
        srv.close()


@pytest.mark.parametrize("compression", [True, False])
def test_messages_round_trip(native, compression):
    srv = WsServer()
    try:
        with Session(client_identifier="chrome_160", timeout=5) as s:
            with s.ws_connect(srv.url(), compression=compression) as ws:
                for message in ["hello", "hello", "ü" * 1000, b"\x00\x01" * 40000, b""]:
                    ws.send(message)
                    assert ws.recv(timeout=5) == message
                ws.ping(b"p")
                ws.send("ping-me"); ws.send("after")
                assert ws.recv(timeout=5) == "after"  # the server's ping is answered, not returned
                with pytest.raises(tamamo.ReadTimeout):
                    ws.recv(timeout=0.2)
            assert ws.closed and ws.close_code == 1000
        assert _last_close(srv) == struct.pack("!H", 1000)
        data = [(rsv, op, p) for rsv, op, p in srv.frames if op in (1, 2)]
        assert all(rsv == (4 if compression else 0) for rsv, _, _ in data)
        if compression:  # context takeover: the second "hello" is shorter than the first
            assert len(data[1][2]) < len(data[0][2])
        assert (0, 10, b"srv") in srv.frames and (0, 9, b"p") in srv.frames
    finally:
        srv.close()


def test_server_close_and_protocol_errors(native):
    srv = WsServer()
    try:
        with Session(timeout=5) as s:
            ws = s.ws_connect(srv.url())
            ws.send("close-me")
            with pytest.raises(WebSocketClosed) as info:
                ws.recv(timeout=5)
            assert (info.value.code, info.value.reason) == (4001, "bye") and ws.closed
            with pytest.raises(WebSocketClosed):
                ws.send("late")
            ws = s.ws_connect(srv.url())
            ws.send("bad-utf8")
            with pytest.raises(WebSocketError):
                ws.recv(timeout=5)
            assert ws.closed
        assert _last_close(srv, 1007)[:2] == struct.pack("!H", 1007)
    finally:
        srv.close()


def _last_close(srv, code: int = 1000) -> bytes:
    """The payload of the last close frame the server read, once one with this code
    arrived: the server's thread reads it after the client has returned."""
    deadline = time.monotonic() + 5
    while not (srv.closes and srv.closes[-1][:2] == struct.pack("!H", code)) and time.monotonic() < deadline:
        time.sleep(0.01)
    return srv.closes[-1] if srv.closes else b""


def test_refused_handshake(native):
    srv = WsServer(status=403)
    try:
        with Session(timeout=5) as s:
            with pytest.raises(WebSocketHandshakeError) as info:
                s.ws_connect(srv.url())
            assert info.value.response.status_code == 403 and info.value.response.text == "go away"
            with pytest.raises(tamamo.InvalidRequestError):
                s.ws_connect("ftp://localhost/")
    finally:
        srv.close()


def test_session_close_ends_websocket(native):
    srv = WsServer()
    try:
        s = Session(timeout=5)
        ws = s.ws_connect(srv.url())
        errors = []
        def reader():
            try: ws.recv()
            except WebSocketClosed as exc: errors.append(exc.code)
        thread = threading.Thread(target=reader); thread.start(); time.sleep(0.3)
        s.close(); thread.join(5)
        assert errors == [1006] and ws.closed
    finally:
        srv.close()


def test_async_websocket(native):
    srv = WsServer()

    async def main():
        async with AsyncSession(client_identifier="firefox_162", timeout=5) as s:
            async with await s.ws_connect(srv.url()) as ws:
                await ws.send("a")
                assert await ws.recv(timeout=5) == "a"
                with pytest.raises(tamamo.ReadTimeout):
                    await ws.recv(timeout=0.2)
                task = asyncio.create_task(ws.recv())
                await asyncio.sleep(0.1); task.cancel()
                await ws.send("b")
                assert await ws.recv(timeout=5) == "b"  # a cancelled recv loses nothing
                await ws.send("close-me")
                with pytest.raises(WebSocketClosed):
                    async for _ in ws: pass
            assert ws.close_code == 4001
    try:
        asyncio.run(main())
    finally:
        srv.close()


class RawWs:
    """A server that runs ``script(conn, head)`` on each connection after reading the
    request head: misbehaviours the echo server does not have."""

    def __init__(self, script):
        self.script = script
        self.sock = socket.socket(); self.sock.bind(("127.0.0.1", 0)); self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/ws"

    def _accept(self) -> None:
        while True:
            try: conn, _ = self.sock.accept()
            except OSError: return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn) -> None:
        buf = b""
        try:
            while b"\r\n\r\n" not in buf:
                data = conn.recv(65536)
                if not data: return
                buf += data
            self.script(conn, buf.split(b"\r\n\r\n", 1)[0].decode("latin-1"))
        except OSError:
            pass
        finally:
            conn.close()

    @staticmethod
    def accept(conn, head: str, extensions: str | None = None) -> None:
        key = next(line.split(": ", 1)[1] for line in head.split("\r\n") if line.lower().startswith("sec-websocket-key:"))
        accept = base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()
        ext = f"Sec-WebSocket-Extensions: {extensions}\r\n" if extensions else ""
        conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      f"Sec-WebSocket-Accept: {accept}\r\n{ext}\r\n").encode())

    def close(self) -> None:
        self.sock.close()


def test_a_refusal_whose_body_stalls_ends_at_the_timeout(native):
    def script(conn, head):
        conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\nshort")
        time.sleep(10)
    srv = RawWs(script)
    try:
        with Session(timeout=1.5) as s:
            started = time.monotonic()
            with pytest.raises(tamamo.RequestError):
                s.ws_connect(srv.url())
            assert time.monotonic() - started < 5
    finally:
        srv.close()


def test_compressed_fragments_are_held_to_max_message_size(native):
    def fragments(conn, head):
        RawWs.accept(conn, head, "permessage-deflate")
        frames = bytes([0x42, 126]) + struct.pack("!H", 1000) + os.urandom(1000)  # RSV1, binary, not final
        for _ in range(200):
            frames += bytes([0x00, 126]) + struct.pack("!H", 1000) + os.urandom(1000)
        try: conn.sendall(frames)
        except OSError: pass
        time.sleep(2)
    srv = RawWs(fragments)
    try:
        with Session(timeout=5) as s:
            ws = s.ws_connect(srv.url(), max_message_size=2000)
            with pytest.raises(WebSocketError, match="max_message_size"):
                ws.recv(timeout=5)
            assert ws.close_code == 1009 and len(ws._parts) <= 4
    finally:
        srv.close()


def test_duplicate_extension_parameters_fail_the_connection(native):
    def script(conn, head):
        RawWs.accept(conn, head, "permessage-deflate; server_no_context_takeover; server_no_context_takeover")
        time.sleep(1)
    srv = RawWs(script)
    try:
        with Session(timeout=5) as s, pytest.raises(WebSocketError):
            s.ws_connect(srv.url())
    finally:
        srv.close()


def test_a_server_that_stops_reading_does_not_hold_send_and_close(native):
    stop = threading.Event()
    def script(conn, head):
        RawWs.accept(conn, head)
        stop.wait(15)  # reads nothing
    srv = RawWs(script)
    try:
        with Session(timeout=1) as s:
            ws = s.ws_connect(srv.url())
            result = []
            def sender():
                try:
                    while True: ws.send(b"x" * (1 << 20))
                except Exception as exc: result.append(exc)
            thread = threading.Thread(target=sender, daemon=True); thread.start()
            time.sleep(0.3)
            started = time.monotonic()
            ws.close(timeout=0.5)
            assert time.monotonic() - started < 3 and ws.closed
            thread.join(5)
            assert result and isinstance(result[0], (tamamo.WriteTimeout, WebSocketClosed))
    finally:
        stop.set(); srv.close()


def test_a_protocol_error_is_not_held_by_a_stalled_send(native):
    stop = threading.Event()
    def script(conn, head):
        RawWs.accept(conn, head)
        time.sleep(0.5)
        WsServer._send(conn, 3, b"")  # a reserved opcode; then reads nothing
        stop.wait(15)
    srv = RawWs(script)
    try:
        with Session(timeout=30) as s:
            ws = s.ws_connect(srv.url())
            result = []
            def sender():
                try:
                    while True: ws.send(b"x" * (1 << 20))
                except Exception as exc: result.append(exc)
            thread = threading.Thread(target=sender, daemon=True); thread.start()
            started = time.monotonic()
            with pytest.raises(WebSocketError, match="unknown opcode"):
                ws.recv(timeout=10)
            assert time.monotonic() - started < 4 and ws.closed and ws.close_code == 1002
            thread.join(5)
            assert result and isinstance(result[0], WebSocketClosed)
    finally:
        stop.set(); srv.close()


def test_closing_an_async_websocket_stops_its_reader(native):
    def script(conn, head):
        RawWs.accept(conn, head)
        for i in range(20): WsServer._send(conn, 1, f"m{i}".encode())
        time.sleep(3)
    srv = RawWs(script)

    async def main():
        async with AsyncSession(timeout=5) as s:
            ws = await s.ws_connect(srv.url(), max_queue=4)
            assert await ws.recv(timeout=5) == "m0"
            await ws.close(timeout=0.5)
            ws._reader.join(3)
            assert not ws._reader.is_alive()
            with pytest.raises(WebSocketClosed):
                await ws.recv(timeout=1)
    try:
        asyncio.run(main())
    finally:
        srv.close()
