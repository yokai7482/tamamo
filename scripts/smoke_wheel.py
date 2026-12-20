#!/usr/bin/env python3
"""Smoke test for an *installed* tamamo wheel (CI: run from outside the source tree).

Checks: the package imports from site-packages, the bundled native library loads
through ctypes, and sync + async requests against a local HTTP server work,
including prompt async cancellation. No external network access.
"""
from __future__ import annotations

import asyncio
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import tamamo


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "/s")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/slow"):
            time.sleep(2)
        body = b"smoke-ok"
        try:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", "smoke=1; Path=/")
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *_: object) -> None:
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 64  # the threaded check dials at once
    daemon_threads = True


async def _async_checks(base: str) -> None:
    loop_errors: list[str] = []
    asyncio.get_running_loop().set_exception_handler(lambda _loop, ctx: loop_errors.append(str(ctx.get("message"))))
    async with tamamo.AsyncSession(timeout=10) as session:
        response = await session.get(base + "/a")
        assert response.status_code == 200 and response.content == b"smoke-ok", response
        started = time.monotonic()
        try:
            await asyncio.wait_for(session.get(base + "/slow"), timeout=0.2)
        except asyncio.TimeoutError:
            pass
        else:
            raise AssertionError("slow request was not cancelled")
        elapsed = time.monotonic() - started
        assert elapsed < 1.0, f"cancellation took {elapsed:.2f}s"
        await asyncio.sleep(0.3)  # the aborted native call finishes and its late result is released
    assert not loop_errors, loop_errors


def main() -> int:
    package = Path(tamamo.__file__).resolve().parent
    library = tamamo._libraryPath()
    gil = getattr(sys, "_is_gil_enabled", lambda: True)()
    print(f"python {sys.version.split()[0]}{'' if gil else ' (free-threaded, no GIL)'} | package {package} | native {library.name}")
    assert "site-packages" in str(package) or "dist-packages" in str(package), "not testing the installed wheel"
    assert library.is_file(), library
    tamamo._native()

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with tamamo.Session(timeout=10) as session:
            response = session.get(base + "/s")
            assert response.status_code == 200 and response.text == "smoke-ok", response
            assert session.cookies.get("smoke") == "1", session.cookies.export()
            with session.get(base + "/s", stream=True) as streamed:
                assert b"".join(streamed.iter_bytes(3)) == b"smoke-ok"
            assert tamamo._debugStats()["streams"] == 0
            trace = response.trace()
            assert trace["request"]["header_source"] == "wire" and trace["response"]["status"] == 200, trace
            clone = tamamo.Session.from_profile(session.export_profile())
            assert list(clone.headers.items()) == list(session.headers.items())
            assert tamamo.fingerprint_diff(session.export_profile(), clone.get(base + "/s")) == []
            clone.close()
            redirected = session.get(base + "/redirect")
            assert [h.status_code for h in redirected.history] == [302] and redirected.url.endswith("/s"), redirected
            # one session from several threads at once (in parallel on a free-threaded Python)
            failures: list[str] = []

            def worker() -> None:
                try:
                    for _ in range(20):
                        assert session.get(base + "/s").content == b"smoke-ok"
                except Exception as exc:  # noqa: BLE001 - reported below
                    failures.append(repr(exc))
            workers = [threading.Thread(target=worker) for _ in range(8)]
            for t in workers:
                t.start()
            for t in workers:
                t.join(60)
            assert not failures and not any(t.is_alive() for t in workers), failures
        asyncio.run(_async_checks(base))
    finally:
        server.shutdown()
        server.server_close()
    print("smoke OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
