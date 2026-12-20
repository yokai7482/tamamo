"""AsyncSession over native async calls (tamamo_call_start, tamamo_stream_read_start,
tamamo_call_wait): no thread waits for a request or a body read; offline."""
from __future__ import annotations

import asyncio
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

import tamamo
from tamamo import AsyncSession, Session

CHUNK = b"y" * 65536


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_: object) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        try:
            if parts.path == "/big":
                total = int(query["n"])
                self.send_response(200)
                self.send_header("Content-Length", str(total))
                self.end_headers()
                sent = 0
                while sent < total:
                    piece = CHUNK[: min(len(CHUNK), total - sent)]
                    self.wfile.write(piece)
                    sent += len(piece)
                return
            time.sleep(float(query.get("d", "0")))
            body = parts.path.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    def do_POST(self) -> None:  # noqa: N802
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        answer = str(len(body)).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 1024  # every connection of the concurrency test at once

    def server_activate(self) -> None:
        if sys.platform != "win32":
            return super().server_activate()
        # client editions of Windows cut a backlog above 200 down to 200 and refuse the
        # connections past it; SOMAXCONN_HINT (a negative backlog, which Python's listen
        # turns into 0) asks for the size as given
        import ctypes
        if ctypes.WinDLL("ws2_32").listen(ctypes.c_size_t(self.socket.fileno()), -self.request_queue_size) != 0:
            super().server_activate()


@pytest.fixture(scope="module")
def server():
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    if not tamamo._nativeAsync():
        pytest.skip("the native library has no async calls")
    httpd = _Server(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    httpd.server_close()


def _settle(predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def _ourThreads() -> list[str]:
    return [t.name for t in threading.enumerate() if t.name.startswith("tamamo")]


def test_requests_beyond_the_pool_size_wait_together(server):
    # 64 pool threads would take five rounds of 0.6 s for 300 requests
    count, delay = 300, 0.6
    seen: list[int] = []

    async def main() -> float:
        async with AsyncSession(timeout=20) as session:
            async def one(i: int) -> str:
                return (await session.get(f"{server}/r{i}?d={delay}")).text
            started = time.monotonic()
            tasks = [asyncio.ensure_future(one(i)) for i in range(count)]
            await asyncio.sleep(delay / 2)
            seen.append(len(_ourThreads()))
            texts = await asyncio.gather(*tasks)
            assert texts == [f"/r{i}" for i in range(count)]
            return time.monotonic() - started

    elapsed = asyncio.run(main())
    assert elapsed < delay * 4, elapsed
    # the waiting thread, and pool threads left by other tests: none per request
    assert seen[0] < 70, seen
    assert _settle(lambda: "tamamo-async" not in _ourThreads())  # it ends with the last result


def test_a_streamed_body_is_read_without_the_pool(server, monkeypatch):
    def blocking(*_args, **_kwargs):
        raise AssertionError("an async read went to the pool")
    monkeypatch.setattr(tamamo._NativeStream, "read", blocking)
    size = 5_000_000 + 123

    async def main() -> int:
        async with AsyncSession(timeout=20) as session:
            response = await session.get(f"{server}/big?n={size}", stream=True)
            total = 0
            async for chunk in response.aiter_bytes(1 << 16):
                total += len(chunk)
            again = await session.get(f"{server}/big?n=70000", stream=True)
            assert len(await again.aread()) == 70000
            return total

    assert asyncio.run(main()) == size


def test_a_cancelled_request_leaves_nothing_in_flight(server):
    holder: dict[str, AsyncSession] = {}

    async def main() -> None:
        session = holder["s"] = AsyncSession(timeout=10)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(session.get(f"{server}/slow?d=1", stream=True), 0.1)
        # the session goes on with the next request
        assert (await session.get(f"{server}/next")).text == "/next"
        await session.close()

    asyncio.run(main())
    assert _settle(lambda: tamamo._debugStats()["inflight"] == 0)
    assert _settle(lambda: not holder["s"]._core._inflight)


def test_a_result_that_comes_after_its_loop_closed_is_released(server):
    # cancelled at the very end of the loop: the response arrives once the loop is gone
    holder: dict[str, AsyncSession] = {}

    async def main() -> None:
        session = holder["s"] = AsyncSession(timeout=10)
        task = asyncio.ensure_future(session.get(f"{server}/slow?d=0.3", stream=True))
        await asyncio.sleep(0.05)
        task.cancel()

    asyncio.run(main())
    assert _settle(lambda: not holder["s"]._core._inflight)
    assert _settle(lambda: tamamo._debugStats()["inflight"] == 0)
    assert _settle(lambda: tamamo._debugStats()["streams"] == 0)
    holder["s"]._core._closed = True


def test_bodies_and_files_go_over_native_calls(server, tmp_path):
    path = tmp_path / "upload.bin"
    path.write_bytes(b"z" * 3_000_000)

    async def chunks():
        for _ in range(4):
            yield b"a" * 100_000

    async def main() -> list[str]:
        async with AsyncSession(timeout=20) as session:
            with open(path, "rb") as file:
                fromFile = await session.post(server + "/", data=file)
            fromIterator = await session.post(server + "/", data=chunks(), headers={"Content-Length": "400000"})
            fromBytes = await session.post(server + "/", data=b"b" * 1000)
            return [fromFile.text, fromIterator.text, fromBytes.text]

    assert asyncio.run(main()) == ["3000000", "400000", "1000"]


def test_an_older_library_uses_the_pool(server, monkeypatch):
    monkeypatch.setattr(tamamo, "_nativeAsync", lambda: False)

    async def main() -> tuple[str, bytes]:
        async with AsyncSession(timeout=10) as session:
            text = (await session.get(f"{server}/old")).text
            streamed = await session.get(f"{server}/big?n=100000", stream=True)
            return text, await streamed.aread()

    text, body = asyncio.run(main())
    assert text == "/old" and len(body) == 100000


def test_a_waiting_thread_that_cannot_start_fails_one_request(server, monkeypatch):
    completions = tamamo._completions
    assert _settle(lambda: completions._thread is None, 5)
    start = threading.Thread.start
    def refuse(self):
        if self.name == "tamamo-async":
            monkeypatch.setattr(threading.Thread, "start", start)
            raise RuntimeError("can't start new thread")
        start(self)
    monkeypatch.setattr(threading.Thread, "start", refuse)

    async def main() -> str:
        async with AsyncSession(timeout=10) as s:
            with pytest.raises(RuntimeError):
                await s.get(f"{server}/first")
            return (await s.get(f"{server}/second")).text

    assert asyncio.run(main()) == "/second"
    assert not completions._pending


def test_the_waiting_thread_serves_back_to_back_requests(server):
    starts = []
    original = threading.Thread.start
    def counting(self):
        if self.name == "tamamo-async": starts.append(1)
        original(self)

    async def main() -> None:
        async with AsyncSession(timeout=10) as s:
            for _ in range(30):
                await s.get(f"{server}/n")

    threading.Thread.start = counting  # type: ignore[method-assign]
    try: asyncio.run(main())
    finally: threading.Thread.start = original  # type: ignore[method-assign]
    assert len(starts) <= 1


def test_a_cancelled_request_is_cancelled_natively_once(server):
    async def main() -> None:
        async with AsyncSession(timeout=10) as s:
            for _ in range(20):
                with pytest.raises(asyncio.TimeoutError):
                    await asyncio.wait_for(s.get(f"{server}/slow?d=0.3"), 0.02)
            await asyncio.sleep(0.6)  # the late results come and go to orphan

    before = tamamo._debugStats()["tombstones"]
    asyncio.run(main())
    assert _settle(lambda: tamamo._debugStats()["inflight"] == 0)
    assert tamamo._debugStats()["tombstones"] - before <= 2


def test_the_sync_session_is_unchanged(server):
    with Session(timeout=10) as session:
        assert session.get(f"{server}/sync").text == "/sync"
        assert session.post(server + "/", data=b"c" * 10).text == "10"
