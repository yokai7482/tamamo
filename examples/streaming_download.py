"""Streaming: read large response bodies in chunks.

This example shows how to:

* Download a body to a file chunk by chunk with stream=True.
* Refuse bodies above a size limit with max_content_size.
* Stop reading a stream early and release the connection.
* Read a stream with AsyncSession, chunk by chunk or all at once.

Run it from the repository root:

    python examples/streaming_download.py

By default the example talks to https://httpbin.org. To use another
httpbin-compatible server, set the HTTPBIN environment variable, for example
HTTPBIN=http://127.0.0.1:8080.
"""

import asyncio
import hashlib
import os
import tempfile
from pathlib import Path

from tamamo import AsyncSession, ResponseTooLarge, Session

BASE = os.environ.get("HTTPBIN", "https://httpbin.org")


def download_to_file(s: Session, target: Path) -> None:
    """Write a response body to a file without holding it in memory."""
    # With stream=True the request returns as soon as the headers arrive, and
    # the body is read while you iterate. The with block closes the response
    # even if the loop raises.
    with s.get(f"{BASE}/stream-bytes/102400", stream=True) as r:
        r.raise_for_status()
        digest, size = hashlib.sha256(), 0
        with target.open("wb") as f:
            for chunk in r.iter_bytes(16384):
                f.write(chunk)
                digest.update(chunk)
                size += len(chunk)
    print(f"downloaded {size} bytes, sha256 {digest.hexdigest()[:16]}...")


def limit_body_size(s: Session) -> None:
    """Reject a body that is larger than expected."""
    # max_content_size protects against huge or endless responses. The limit
    # applies to the decompressed body, so a small gzip bomb is caught too.
    try:
        s.get(f"{BASE}/bytes/50000", max_content_size=10000)
    except ResponseTooLarge as e:
        print("too large:", e.kind)


def read_part_of_a_stream(s: Session) -> None:
    """Read the first chunk of a stream and drop the rest."""
    # Leaving the with block closes the stream and frees the connection, so
    # you do not have to read the body to the end.
    with s.get(f"{BASE}/stream-bytes/102400", stream=True) as r:
        first = next(r.iter_bytes(1024))
        print("read only", len(first), "bytes of the stream")


async def stream_async() -> None:
    """Read streamed bodies with AsyncSession."""
    async with AsyncSession(timeout=30) as s:
        # The request itself is awaited first; the response is then used as
        # an async context manager that closes the stream.
        async with await s.get(f"{BASE}/stream-bytes/65536", stream=True) as r:
            total = 0
            async for chunk in r.aiter_bytes(8192):
                total += len(chunk)
        print("async stream:", total, "bytes")

        # aread() reads the rest of a streamed body at once.
        r = await s.get(f"{BASE}/bytes/2048", stream=True)
        body = await r.aread()
        print("aread:", len(body), "bytes")


def main() -> None:
    with Session(timeout=30) as s:
        with tempfile.TemporaryDirectory() as folder:
            download_to_file(s, Path(folder) / "download.bin")
        limit_body_size(s)
        read_part_of_a_stream(s)
    asyncio.run(stream_async())


if __name__ == "__main__":
    main()
