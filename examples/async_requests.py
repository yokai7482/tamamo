"""Async requests: concurrency, a concurrency limit, timeouts, and cancellation.

This example shows how to:

* Run many requests at once with AsyncSession and asyncio.gather().
* Cap the number of requests in flight with an asyncio.Semaphore.
* Set a timeout for a single request.
* Cancel a request with Task.cancel() or asyncio.wait_for().

Run it from the repository root:

    python examples/async_requests.py

By default the example talks to https://httpbin.org. To use another
httpbin-compatible server, set the HTTPBIN environment variable, for example
HTTPBIN=http://127.0.0.1:8080.
"""

import asyncio
import os
import time

from tamamo import AsyncSession, Timeout

BASE = os.environ.get("HTTPBIN", "https://httpbin.org")


async def run_concurrently(s: AsyncSession) -> None:
    """Send ten requests at the same time."""
    # The session shares its connections between concurrent requests, so the
    # ten requests do not open ten TLS handshakes.
    start = time.perf_counter()
    responses = await asyncio.gather(
        *(s.get(f"{BASE}/get", params={"n": i}) for i in range(10))
    )
    elapsed = time.perf_counter() - start
    print("10 requests:", [r.status_code for r in responses], f"{elapsed:.2f} s")


async def run_with_limit(s: AsyncSession) -> None:
    """Keep at most three requests in flight."""
    # AsyncSession does not queue requests for you. A semaphore is the usual
    # way to stay polite to a server or within a rate limit.
    limit = asyncio.Semaphore(3)

    async def fetch(i: int) -> str:
        async with limit:
            r = await s.get(f"{BASE}/get", params={"i": i})
            return r.json()["args"]["i"]

    results = await asyncio.gather(*(fetch(i) for i in range(6)))
    print("with a limit:", results)


async def time_out_one_request(s: AsyncSession) -> None:
    """Override the session timeout for one slow request."""
    # A number is the time limit in seconds for the whole request. The server
    # waits three seconds before it answers, so a one-second limit fails.
    try:
        await s.get(f"{BASE}/delay/3", timeout=1)
    except Timeout as e:
        print(f"timed out: kind={e.kind} stage={e.stage} after {e.elapsed:.1f} s")


async def cancel_requests(s: AsyncSession) -> None:
    """Cancel requests from asyncio."""
    # Cancelling the task also cancels the request in the native library, so
    # the connection is not left busy in the background.
    task = asyncio.create_task(s.get(f"{BASE}/delay/3"))
    await asyncio.sleep(0.5)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        print("task cancelled")

    # asyncio.wait_for() cancels the request the same way when it gives up.
    try:
        await asyncio.wait_for(s.get(f"{BASE}/delay/3"), timeout=0.5)
    except TimeoutError:
        print("wait_for gave up")


async def main() -> None:
    async with AsyncSession(timeout=20) as s:
        await run_concurrently(s)
        await run_with_limit(s)
        await time_out_one_request(s)
        await cancel_requests(s)


if __name__ == "__main__":
    asyncio.run(main())
