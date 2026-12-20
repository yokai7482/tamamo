"""Cookies: the session cookie jar, per-request cookies, and cookie files.

This example shows how to:

* Let the session store cookies from Set-Cookie and send them back.
* Set a cookie by hand, with or without a domain.
* Send a cookie with one request without storing it.
* Save the jar to a JSON or Netscape cookies.txt file and load it into a
  new session.

Run it from the repository root:

    python examples/cookies.py

By default the example talks to https://httpbin.org. To use another
httpbin-compatible server, set the HTTPBIN environment variable, for example
HTTPBIN=http://127.0.0.1:8080.
"""

import os
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from tamamo import CookieJar, Session

BASE = os.environ.get("HTTPBIN", "https://httpbin.org")
HOST = urlsplit(BASE).hostname


def server_cookies(s: Session) -> dict:
    """Return the cookies the server received, as reported by httpbin."""
    return s.get(f"{BASE}/cookies").json()["cookies"]


def use_the_jar(s: Session) -> None:
    """Receive, set, send, and delete cookies within one session."""
    # Cookies from Set-Cookie headers land in s.cookies and are sent back on
    # later requests to the same site, like in a browser.
    s.get(f"{BASE}/cookies/set", params={"session": "abc123", "theme": "dark"})
    print("jar:", s.cookies.to_dict())
    print("server sees:", server_cookies(s))

    # A cookie with a domain follows the RFC 6265 domain rules. A cookie
    # without a domain is sent to every host, which matches requests.
    s.cookies.set("consent", "yes", domain=HOST)
    print("after set:", server_cookies(s))

    # cookies= on a request adds cookies to that request only. They are never
    # stored in the jar unless the server sets them.
    r = s.get(f"{BASE}/cookies", cookies={"preview": "1"})
    print("with a per-request cookie:", r.json()["cookies"])
    print("still in the jar:", sorted(s.cookies.to_dict()))

    # A Set-Cookie with Max-Age=0 removes the cookie from the jar.
    s.get(f"{BASE}/cookies/delete", params={"theme": ""})
    print("after delete:", sorted(s.cookies.to_dict()))


def save_and_restore(s: Session, folder: Path) -> None:
    """Save the jar to files and load it into new sessions."""
    # save() picks the format from the file name: JSON by default, the
    # Netscape cookies.txt format for *.txt. The JSON format is the one that
    # browser extensions such as Cookie-Editor export and import.
    json_file = folder / "cookies.json"
    txt_file = folder / "cookies.txt"
    s.cookies.save(json_file)
    s.cookies.save(txt_file)
    print("saved:", json_file.name, txt_file.name)

    # from_file() detects the format, so the same call reads both files, as
    # well as exports from other tools such as curl or Playwright.
    for path in (json_file, txt_file):
        jar = CookieJar.from_file(path)
        with Session(cookies=jar, timeout=20) as restored:
            print(f"restored from {path.name}:", server_cookies(restored))

    # Each item in a jar describes one cookie with all of its attributes.
    for cookie in CookieJar.from_file(json_file):
        print(
            f"  {cookie.name}={cookie.value} domain={cookie.domain}"
            f" path={cookie.path} host_only={cookie.host_only}"
        )


def main() -> None:
    with Session(timeout=20) as s:
        use_the_jar(s)
        with tempfile.TemporaryDirectory() as folder:
            save_and_restore(s, Path(folder))


if __name__ == "__main__":
    main()
