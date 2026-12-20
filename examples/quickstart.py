"""Quickstart: the basic request and response workflow.

This example shows how to:

* Send a one-shot request with query parameters.
* Reuse a session that impersonates a specific browser.
* Send JSON, form, and raw bodies.
* Add headers for a single request.
* Check status codes and follow redirects.

Run it from the repository root:

    python examples/quickstart.py

By default the example talks to https://httpbin.org. To use another
httpbin-compatible server, set the HTTPBIN environment variable, for example
HTTPBIN=http://127.0.0.1:8080.
"""

import os

import tamamo
from tamamo import Profiles, Session

BASE = os.environ.get("HTTPBIN", "https://httpbin.org")


def one_shot_request() -> None:
    """Send a single request without managing a session."""
    # A one-shot call creates a session with the default profile (the latest
    # Chrome), sends the request, and closes the session again. Use it for
    # scripts that make a single request.
    r = tamamo.get(f"{BASE}/get", params={"q": "tamamo", "page": 2})
    print("status:", r.status_code, f"HTTP/{r.http_version}")
    print(f"elapsed: {r.elapsed * 1000:.0f} ms")
    print("query arguments:", r.json()["args"])


def session_requests() -> None:
    """Reuse one session for several requests."""
    # A session keeps connections, cookies, and headers between requests, so
    # every request after the first one is faster and looks like the same
    # browser tab.
    with Session(client_identifier=Profiles.CHROME_152, timeout=20) as s:
        print("User-Agent:", s.headers["User-Agent"])

        # json= serializes the object and sets Content-Type: application/json.
        r = s.post(f"{BASE}/post", json={"name": "tamamo", "tags": ["a", "b"]})
        print("JSON body:", r.json()["json"])

        # A dict in data= is sent as an HTML form
        # (application/x-www-form-urlencoded).
        r = s.post(f"{BASE}/post", data={"user": "alice", "remember": "1"})
        print("form body:", r.json()["form"])

        # A str or bytes in data= is sent as is.
        r = s.put(f"{BASE}/put", data="plain text body")
        print("raw body:", r.json()["data"])

        # Per-request headers are merged over the session headers for this
        # request only.
        r = s.get(f"{BASE}/headers", headers={"X-Request-Id": "42"})
        print("X-Request-Id:", r.json()["headers"].get("X-Request-Id"))

        check_status(s)
        follow_redirects(s)


def check_status(s: Session) -> None:
    """Show that error statuses are responses, not exceptions."""
    r = s.get(f"{BASE}/status/404")
    print("404 ok:", r.ok)
    # raise_for_status() turns a 4xx or 5xx status into an exception when you
    # want the request to fail loudly.
    try:
        r.raise_for_status()
    except tamamo.HTTPStatusError as e:
        print("raise_for_status:", e)


def follow_redirects(s: Session) -> None:
    """Follow a chain of redirects and inspect the intermediate responses."""
    # Redirects are followed automatically, up to 20 in a row. Each
    # intermediate response is kept in r.history.
    r = s.get(f"{BASE}/redirect/2")
    print("redirect chain:", [h.status_code for h in r.history], "->", r.url)


if __name__ == "__main__":
    one_shot_request()
    session_requests()
