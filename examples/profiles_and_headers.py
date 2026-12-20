"""Profiles and headers: choose a client and control the headers it sends.

This example shows how to:

* Find profiles and look at the default headers of a profile.
* Change the operating system a profile claims to run on.
* Add, change, remove, and reorder headers for a session or one request.
* Override the Sec-CH-UA header for one request with sec_ch_ua().
* Replace the whole header set.
* Use the okhttp header style of Android apps.

Run it from the repository root:

    python examples/profiles_and_headers.py

By default the example talks to https://httpbin.org. To use another
httpbin-compatible server, set the HTTPBIN environment variable, for example
HTTPBIN=http://127.0.0.1:8080.
"""

import os

from tamamo import ALL_IDENTIFIERS, Session, default_headers, find
from tamamo.profiles import sec_ch_ua

BASE = os.environ.get("HTTPBIN", "https://httpbin.org")


def header(headers: dict, name: str) -> str | None:
    """Look up a header in an httpbin echo, ignoring the case of its name."""
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def explore_profiles() -> None:
    """List profiles and show what a profile sends by default."""
    # find() searches the profile identifiers by substring.
    print(len(ALL_IDENTIFIERS), "profiles, Safari on iOS:", find("safari_ios"))

    # Every browser profile comes with that browser's headers, in its order.
    print("Firefox 147 headers:")
    for name, value in default_headers("firefox_147").items():
        print(f"  {name}: {value}")

    # client_os changes the platform parts of the headers (User-Agent and
    # Sec-CH-UA-Platform). It does not change the TLS handshake.
    with Session(client_identifier="chrome_152", client_os="macos") as s:
        print("Chrome on macOS:", s.headers["User-Agent"])


def edit_headers() -> None:
    """Change session headers and per-request headers."""
    with Session(client_identifier="safari_ios_18_0", timeout=20) as s:
        print("Safari on iOS:", s.headers["User-Agent"])

        # Header names are case-insensitive. Over HTTP/1.1 the name is sent
        # with the spelling you give; HTTP/2 and HTTP/3 send it lowercase.
        s.headers["X-App-Version"] = "3.1"
        s.headers.update({"Accept-Language": "de-DE,de;q=0.9"})

        # For one request, None removes a header and header_order moves the
        # listed headers to the front.
        r = s.get(
            f"{BASE}/headers",
            headers={"Accept-Encoding": None, "X-Trace": "abc"},
            header_order=["X-Trace", "User-Agent"],
        )
        sent = r.json()["headers"]
        print("sent:", sorted(sent))
        print("Accept-Encoding removed:", header(sent, "Accept-Encoding") is None)


def override_client_hints() -> None:
    """Send a different Sec-CH-UA brand list for one request."""
    # sec_ch_ua() builds the Sec-CH-UA value that a given Chromium version
    # sends, including the browser's own brand order and GREASE brand. Use it
    # instead of a hand-written string so the value stays consistent with
    # the User-Agent version.
    with Session(client_identifier="chrome_152", timeout=20) as s:
        print("Chrome sec-ch-ua:", s.headers["sec-ch-ua"])

        # brand=None describes a plain Chromium build without a vendor brand.
        chromium = sec_ch_ua(152, brand=None)
        r = s.get(f"{BASE}/headers", headers={"sec-ch-ua": chromium})
        print("Chromium sec-ch-ua:", header(r.json()["headers"], "sec-ch-ua"))

        # The session headers are unchanged for the next request.
        r = s.get(f"{BASE}/headers")
        print("next request:", header(r.json()["headers"], "sec-ch-ua"))


def replace_all_headers() -> None:
    """Start from an empty header set."""
    # Assigning a dict replaces every profile header, so the session sends
    # only what you set (plus the headers the transport always adds).
    with Session(client_identifier="chrome_152") as s:
        s.headers = {"User-Agent": "my-crawler/1.0", "Accept": "*/*"}
        print("custom set:", dict(s.headers))


def okhttp_style() -> None:
    """Send headers the way an Android app built on okhttp does."""
    # The okhttp4 profiles use okhttp's header style: no browser headers, and
    # the transport adds Host, Connection, Accept-Encoding: gzip, and okhttp's
    # User-Agent the way okhttp does.
    with Session(client_identifier="okhttp4_android_13", timeout=20) as s:
        print("okhttp session headers:", dict(s.headers), "style:", s.header_style)
        r = s.get(f"{BASE}/headers", headers={"Authorization": "Bearer token"})
        print("okhttp on the wire:", r.json()["headers"])


if __name__ == "__main__":
    explore_profiles()
    edit_headers()
    override_client_hints()
    replace_all_headers()
    okhttp_style()
