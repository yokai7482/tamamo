"""Request bodies sent while they are read: iterators of chunks (sync and async) and file
objects larger than one chunk, over HTTP/1.1 and HTTP/2, offline."""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import socket
import ssl
import threading
import time

import pytest

import tamamo
from tamamo import Session

from test_protocol import H2Server


@pytest.fixture(scope="module")
def native():
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    return True


class H1Upload:
    """HTTP/1.1 server that reads the request body (Content-Length or chunked) and answers
    with JSON: its length, SHA-256, Content-Length and Transfer-Encoding. A path of
    /early answers 413 after the head without reading the body, and closes."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        self.requests = 0
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try: c, _ = self.sock.accept()
            except OSError: return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        f = c.makefile("rb")
        try:
            while True:
                line = f.readline()
                if not line: return
                path = line.split()[1].decode()
                headers = {}
                while (line := f.readline()) not in (b"\r\n", b""):
                    name, _, value = line.decode().partition(":")
                    headers[name.strip().lower()] = value.strip()
                self.requests += 1
                if path.startswith("/status/"):
                    body = b"no"
                    c.sendall(f"HTTP/1.1 {path[8:]} X\r\nContent-Length: 2\r\n\r\n".encode() + body)
                    self._body(f, headers)
                    continue
                if path == "/redirect":
                    self._body(f, headers)
                    c.sendall(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /\r\nContent-Length: 0\r\n\r\n")
                    continue
                if path == "/early":
                    c.sendall(b"HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    return
                data = self._body(f, headers)
                out = json.dumps({"length": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                  "cl": headers.get("content-length"), "te": headers.get("transfer-encoding"),
                                  "ct": headers.get("content-type")}).encode()
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                          + str(len(out)).encode() + b"\r\n\r\n" + out)
        except (OSError, ValueError):  # a body cut short
            pass
        finally:
            c.close()

    @staticmethod
    def _body(f, headers) -> bytes:
        if headers.get("transfer-encoding", "").lower() == "chunked":
            data = b""
            while True:
                size = int(f.readline().split(b";")[0], 16)
                if size == 0:
                    while f.readline() not in (b"\r\n", b""): pass
                    return data
                data += f.read(size)
                f.readline()
        return f.read(int(headers.get("content-length") or 0))

    def close(self):
        self.sock.close()


@pytest.fixture()
def h1(native):
    server = H1Upload()
    yield server
    server.close()


def _chunks(total: int, size: int = 100_003):
    data = bytes(range(256)) * (total // 256 + 1)
    data = data[:total]
    return data, (data[i:i + size] for i in range(0, total, size))


def _uploads() -> int:
    return sum(1 for t in threading.enumerate() if t.name == "tamamo-upload")


def _settle():
    for _ in range(100):
        if not _uploads(): return
        time.sleep(0.05)
    raise AssertionError("an upload thread is still running")


def test_a_generator_is_sent_chunked_over_http1(h1):
    data, chunks = _chunks(3_000_000)
    with Session(timeout=10) as s:
        r = s.post(h1.url + "/", data=chunks)
    got = r.json()
    assert got == {"length": len(data), "sha256": hashlib.sha256(data).hexdigest(), "cl": None, "te": "chunked",
                   "ct": "application/octet-stream"}
    assert r._request["body"] == {"length": len(data), "sha256": None}
    _settle()


def test_a_generator_with_content_length_is_sent_with_it(h1):
    data, chunks = _chunks(250_000)
    with Session(timeout=10) as s:
        r = s.post(h1.url + "/", data=chunks, headers={"Content-Length": str(len(data))})
    got = r.json()
    assert got["cl"] == str(len(data)) and got["te"] is None and got["sha256"] == hashlib.sha256(data).hexdigest()


def test_chunks_of_str_bytearray_and_memoryview(h1):
    with Session(timeout=10) as s:
        r = s.post(h1.url + "/", data=iter(["ab", bytearray(b"cd"), memoryview(b"ef"), b"", "\u00e9"]))
    assert r.json()["sha256"] == hashlib.sha256("abcdef\u00e9".encode()).hexdigest()


class _CountingFile(io.BytesIO):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.reads: list[int] = []

    def read(self, size=-1):
        out = super().read(size)
        self.reads.append(size)
        return out


def test_a_large_file_is_read_in_chunks_with_its_length(h1):
    data = bytes(range(256)) * 20_000  # 5 MB
    file = _CountingFile(data)
    file.seek(1000)  # sent from where it stands
    with Session(timeout=10) as s:
        r = s.post(h1.url + "/", data=file)
    got = r.json()
    assert got["cl"] == str(len(data) - 1000) and got["te"] is None
    assert got["sha256"] == hashlib.sha256(data[1000:]).hexdigest()
    assert -1 not in file.reads and max(file.reads) == 1 << 20


def test_a_small_file_and_a_text_file_are_sent_whole(h1):
    with Session(timeout=10) as s:
        small = s.post(h1.url + "/", data=io.BytesIO(b"x" * 5000)).json()
        text = s.post(h1.url + "/", data=io.StringIO("y" * (3 << 20))).json()
    assert small["cl"] == "5000" and small["length"] == 5000
    assert text["cl"] == str(3 << 20) and text["sha256"] == hashlib.sha256(b"y" * (3 << 20)).hexdigest()


def test_an_unseekable_file_is_sent_chunked(h1):
    data = b"z" * (3 << 20)
    reader, writer = socket.socketpair()
    threading.Thread(target=lambda: (writer.sendall(data), writer.close()), daemon=True).start()
    with reader, reader.makefile("rb") as file, Session(timeout=10) as s:
        got = s.post(h1.url + "/", data=file).json()
    assert got["te"] == "chunked" and got["length"] == len(data)


def test_the_error_of_the_source_is_raised(h1):
    def chunks():
        yield b"a" * 1000
        raise ValueError("source broke")
    with Session(timeout=10) as s:
        with pytest.raises(ValueError, match="source broke"):
            s.post(h1.url + "/", data=chunks())
        assert s.get(h1.url + "/").status_code == 200  # the session goes on
    _settle()


def test_a_response_before_the_body_ends_the_upload(h1):
    def endless():
        while True:
            yield b"q" * 65536
    with Session(timeout=10) as s:
        try:
            r = s.post(h1.url + "/early", data=endless())
            assert r.status_code == 413
        except tamamo.RequestError:
            pass  # the server closed while the body was being written
    _settle()


def test_an_iterator_body_is_not_retried(h1):
    with Session(timeout=10, retries=3) as s:
        r = s.post(h1.url + "/status/503", data=iter([b"a", b"b"]))
    assert r.status_code == 503 and r.attempts == 1 and h1.requests == 1


def test_a_redirect_that_keeps_a_streamed_body_is_not_followed(h1):
    with Session(timeout=10) as s:
        r = s.post(h1.url + "/redirect", data=iter([b"ab"]))
        assert r.status_code == 307 and r.history == [] and h1.requests == 1
        r = s.post(h1.url + "/redirect", data=b"ab")  # a body in memory is sent again
        assert r.status_code == 200 and r.json()["length"] == 2


@pytest.mark.parametrize("headers", [{"Content-Length": "2"}, {}], ids=["length", "chunked"])
def test_a_cancelled_upload_ends(h1, headers):
    # the timeout ends the call while the source waits: the HTTP/1.1 transport would wait
    # for its write loop, which waits for the next chunk
    gate = threading.Event()
    def slow():
        yield b"a"
        gate.wait(10)
        yield b"b"
    with Session(timeout=1) as s:
        start = time.perf_counter()
        with pytest.raises(tamamo.Timeout):
            s.post(h1.url + "/", data=slow(), headers=headers)
        assert time.perf_counter() - start < 3
        gate.set()
    _settle()
    assert _settleUploads()


def _settleUploads() -> bool:
    for _ in range(100):
        if not tamamo._debugStats().get("uploads"): return True
        time.sleep(0.05)
    return False


def test_a_cancelled_async_upload_ends(h1):
    async def main():
        gate, closed = asyncio.Event(), []
        async def slow():
            try:
                yield b"a"
                await gate.wait()
                yield b"b"
            finally:
                closed.append(True)
        async with tamamo.AsyncSession(timeout=1) as s:
            start = time.perf_counter()
            with pytest.raises(tamamo.Timeout):
                await s.post(h1.url + "/", data=slow())
            elapsed = time.perf_counter() - start
            for _ in range(100):  # the source is cancelled at its await
                if closed: break
                await asyncio.sleep(0.02)
        return elapsed, closed
    elapsed, closed = asyncio.run(main())
    assert elapsed < 3 and closed
    _settle()


def test_a_streamed_response_releases_its_upload(h1):
    with Session(timeout=10) as s:
        for _ in range(5):
            r = s.post(h1.url + "/", data=iter([b"ab", b"cd"]), stream=True)
            assert r.json()["length"] == 4
            r.close()
    _settle()
    assert _settleUploads()


def test_a_body_that_does_not_match_its_content_length_fails(h1):
    with Session(timeout=5) as s:
        for declared, chunks in (("10", [b"abc"]), ("2", [b"abc"]), ("0", [b"abc"])):
            with pytest.raises(tamamo.RequestError):
                s.post(h1.url + "/", data=iter(chunks), headers={"Content-Length": declared})
        assert s.post(h1.url + "/", data=iter([b""]), headers={"Content-Length": "0"}).json()["length"] == 0
        for declared in ("-5", "1_0", "+3", str(1 << 63)):
            with pytest.raises(tamamo.InvalidRequestError, match="Content-Length"):
                s.post(h1.url + "/", data=iter([b"abc"]), headers={"Content-Length": declared})
    server = H2Upload()
    try:  # HTTP/2 would end the stream where the body ends
        with Session(verify=False, timeout=5, http_version="2") as s:
            for declared in ("10", "2"):
                with pytest.raises(tamamo.RequestError):
                    s.post(f"https://127.0.0.1:{server.port}/", data=iter([b"abc"]), headers={"Content-Length": declared})
            assert s.post(f"https://127.0.0.1:{server.port}/", data=iter([b"abc"]),
                          headers={"Content-Length": "3"}).text.startswith("3 ")
    finally:
        server.close()
    _settle()
    assert _settleUploads()


def test_an_int_chunk_is_refused(h1):
    with Session(timeout=10) as s:
        with pytest.raises(TypeError):
            s.post(h1.url + "/", data=(b for b in b"\x03\x02"))


class _SeekWithoutResult(io.BytesIO):
    def seek(self, *args):  # as paramiko's files: no position returned
        super().seek(*args)


def test_a_file_whose_seek_returns_nothing_is_sent_chunked(h1):
    big = bytes(range(256)) * 9_000
    with Session(timeout=10) as s:
        assert s.post(h1.url + "/", data=_SeekWithoutResult(big)).json()["length"] == len(big)
        assert s.post(h1.url + "/", data="d\u00e9j\u00e0 \u2713").json()["length"] == 10  # a str body: UTF-8


def test_async_iterators_are_sent(h1):
    data = b"w" * 300_000
    async def chunks():
        for i in range(0, len(data), 70_000):
            await asyncio.sleep(0)
            yield data[i:i + 70_000]
    async def main():
        async with tamamo.AsyncSession(timeout=10) as s:
            return (await s.post(h1.url + "/", data=chunks())).json()
    got = asyncio.run(main())
    assert got["length"] == len(data) and got["te"] == "chunked"


def test_an_async_iterator_needs_the_async_session(h1):
    async def chunks():
        yield b"a"
    with Session(timeout=10) as s, pytest.raises(tamamo.InvalidRequestError, match="needs AsyncSession"):
        s.post(h1.url + "/", data=chunks())


class H2Upload(H2Server):
    """HTTP/2 server that reads the request's DATA (opening the flow-control windows as
    it goes) and answers with the SHA-256 of the body once it ends."""

    def _serve(self, c):
        bodies: dict[int, bytearray] = {}
        try:
            with self.ctx.wrap_socket(c, server_side=True) as s:
                self._read(s, 24)
                s.sendall(self._frame(4, 0, 0))
                while True:
                    head = self._read(s, 9)
                    length = int.from_bytes(head[:3], "big")
                    kind, flags = head[3], head[4]
                    stream = int.from_bytes(head[5:9], "big") & 0x7FFFFFFF
                    payload = self._read(s, length)
                    if kind == 4 and not flags & 1:
                        s.sendall(self._frame(4, 1, 0))
                    elif kind == 1:
                        bodies[stream] = bytearray()
                        if flags & 1: self._answer(s, stream, b"")
                    elif kind == 0:
                        bodies[stream] += payload
                        if length:
                            inc = length.to_bytes(4, "big")
                            s.sendall(self._frame(8, 0, 0, inc) + self._frame(8, 0, stream, inc))
                        if flags & 1: self._answer(s, stream, bytes(bodies.pop(stream)))
                    elif kind == 7:
                        return
        except (OSError, ConnectionError, ssl.SSLError):
            pass

    def _answer(self, s, stream: int, body: bytes) -> None:
        out = f"{len(body)} {hashlib.sha256(body).hexdigest()}".encode()
        s.sendall(self._frame(1, 4, stream, b"\x88") + self._frame(0, 1, stream, out))


@pytest.mark.parametrize("identifier", ["chrome_146", "firefox_147"])
def test_streamed_bodies_over_http2(native, identifier):
    server = H2Upload()
    try:
        data, chunks = _chunks(2_500_000, 33_333)
        with Session(client_identifier=identifier, verify=False, timeout=10, http_version="2") as s:
            r = s.post(f"https://127.0.0.1:{server.port}/", data=chunks)
            assert r.http_version == "2"
            assert r.text == f"{len(data)} {hashlib.sha256(data).hexdigest()}"
            big = bytes(range(256)) * 12_000
            r = s.post(f"https://127.0.0.1:{server.port}/", data=io.BytesIO(big))
            assert r.text == f"{len(big)} {hashlib.sha256(big).hexdigest()}"
    finally:
        server.close()
    _settle()


def test_a_lone_surrogate_is_sent_as_the_replacement_character(h1):
    """As a browser converts a string body (USVString): U+FFFD, not an encoding error."""
    with Session(timeout=10) as s:
        assert s.post(h1.url + "/", data=iter(["a\ud800b"])).json()["length"] == 5
        assert s.post(h1.url + "/", data="a\udc00b").json()["length"] == 5


def test_async_chunks_of_a_closed_loop_end_the_body():
    async def source():
        yield b"never"
    loop = asyncio.new_event_loop()
    chunks = tamamo._AsyncChunks(source(), loop)
    loop.close()
    with pytest.raises(asyncio.CancelledError):
        next(chunks)
    chunks.cancel()
    chunks.close()  # no "coroutine was never awaited" for a closed loop
