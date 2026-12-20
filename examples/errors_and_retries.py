"""Errors and retries: exception types, built-in retries, and split timeouts.

This example shows how to:

* Retry failed requests and error statuses with Session(retries=Retry(...)).
* Set separate connect, read, and total time limits with TimeoutConfig or a
  (connect, read) tuple.
* Tell errors apart by exception type and by the kind, stage, and retryable
  attributes.
* Write your own retry loop when you need rules that Retry does not cover.

Run it from the repository root:

    python examples/errors_and_retries.py

By default the example talks to https://httpbin.org. To use another
httpbin-compatible server, set the HTTPBIN environment variable, for example
HTTPBIN=http://127.0.0.1:8080. The example also connects to port 9 on
127.0.0.1, where nothing is expected to listen, to cause a connection error.
"""

import os
import random
import time

import tamamo
from tamamo import (
    ConnectError,
    RequestError,
    Response,
    Retry,
    Session,
    Timeout,
    TimeoutConfig,
    TooManyRedirects,
)

BASE = os.environ.get("HTTPBIN", "https://httpbin.org")

# A URL that refuses connections, used to cause a ConnectError.
CLOSED_PORT = "http://127.0.0.1:9/"

# Methods that are safe to send twice. These are also the methods that
# Retry retries by default.
IDEMPOTENT = {"GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"}


def built_in_retries() -> None:
    """Let the session retry failures and error statuses."""
    # Timeouts, dropped connections, and connection failures are retried with
    # exponential backoff. A request that failed while connecting is retried
    # for every method because nothing was sent yet; other failures only for
    # idempotent methods. statuses= adds response codes to retry, and a
    # Retry-After header from the server is honored.
    retry = Retry(total=2, backoff=0.2, statuses={429, 503})
    with Session(timeout=10, retries=retry) as s:
        r = s.get(f"{BASE}/status/503")
        print("built-in retries:", r.status_code, "after", r.attempts, "attempts")

        try:
            s.get(CLOSED_PORT)
        except ConnectError as e:
            print(f"built-in retries: {type(e).__name__} after {e.attempts} attempts")

        # retries= on one request overrides the session setting. An integer
        # is a shortcut for Retry(total=N).
        r = s.get(f"{BASE}/status/503", retries=0)
        print("retries=0:", r.status_code, "after", r.attempts, "attempt")


def request_with_retries(
    session: Session, method: str, url: str, attempts: int = 3, **kwargs
) -> Response:
    """Send a request and retry it by hand.

    This loop does what retries= does and also prints every attempt. Use it as
    a starting point when you need rules of your own. It retries network
    errors marked as retryable, but only for idempotent methods, with
    exponential backoff and jitter. It also retries 429 and 503 responses and
    honors a Retry-After header given in seconds.
    """
    for attempt in range(1, attempts + 1):
        try:
            r = session.request(method, url, **kwargs)
        except RequestError as e:
            last = attempt == attempts
            if last or not e.retryable or method.upper() not in IDEMPOTENT:
                raise
            print(f"  attempt {attempt}: {type(e).__name__} ({e.kind}), retrying")
        else:
            if r.status_code not in (429, 503) or attempt == attempts:
                return r
            print(f"  attempt {attempt}: HTTP {r.status_code}, retrying")
            # Response headers map each name to a list of values.
            retry_after = r.headers.get("Retry-After", [""])[0]
            if retry_after.isdigit():
                time.sleep(min(int(retry_after), 30))
                continue
        # Jitter spreads retries from many clients over time.
        time.sleep(min(0.2 * 2 ** (attempt - 1), 5) * (0.5 + random.random()))
    raise AssertionError("unreachable")


def inspect_errors() -> None:
    """Cause common errors and print what each exception carries."""
    # TimeoutConfig sets separate limits: 5 seconds to connect, 10 seconds
    # between reads, and 30 seconds for the whole request.
    with Session(timeout=TimeoutConfig(total=30, connect=5, read=10)) as s:
        # A refused connection raises ConnectError, which is retryable.
        try:
            request_with_retries(s, "GET", CLOSED_PORT, attempts=2)
        except ConnectError as e:
            print(
                f"ConnectError: kind={e.kind} stage={e.stage}"
                f" retryable={e.retryable}"
            )
            # __cause__ holds the original error from the native library.
            print("  url:", e.url, "| native cause:", e.__cause__)

        # A (connect, read) tuple is a shortcut for the two most common
        # limits. The server waits three seconds, so the one-second read
        # limit raises ReadTimeout. Every Timeout is also a built-in
        # TimeoutError, so code that catches TimeoutError keeps working.
        try:
            s.get(f"{BASE}/delay/3", timeout=(5, 1))
        except Timeout as e:
            print(
                f"{type(e).__name__}: stage={e.stage} after {e.elapsed:.1f} s,"
                f" TimeoutError: {isinstance(e, TimeoutError)}"
            )

        # More than 20 redirects in a row, the limit that browsers use.
        try:
            s.get(f"{BASE}/redirect/25")
        except TooManyRedirects as e:
            print("TooManyRedirects:", e.kind)

        # Error statuses are responses, not exceptions.
        r = request_with_retries(s, "GET", f"{BASE}/status/503", attempts=2)
        print("final status:", r.status_code)

    # A configuration mistake is raised when you create the session, before
    # anything is sent.
    try:
        Session(client_identifier="chrome_999")
    except tamamo.SessionConfigurationError as e:
        print("SessionConfigurationError:", e)


if __name__ == "__main__":
    built_in_retries()
    inspect_errors()
