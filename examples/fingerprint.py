"""Fingerprints and diagnostics: what a request looked like on the wire.

This example shows how to:

* Read the JA3, JA4, and Akamai HTTP/2 fingerprints of a request.
* Read connection details such as the remote address and TLS version.
* Compare the fingerprints of two clients with fingerprint_diff().
* Save a session setup as a profile and recreate it from that profile.
* Get a redacted trace of a request to attach to a bug report.

Run it from the repository root:

    python examples/fingerprint.py

By default the example talks to https://httpbin.org. To use another
httpbin-compatible server, set the HTTPBIN environment variable, for example
HTTPBIN=http://127.0.0.1:8080.
"""

import json
import os

from tamamo import Session, fingerprint_diff

BASE = os.environ.get("HTTPBIN", "https://httpbin.org")


def show_fingerprint() -> dict:
    """Print the fingerprints and connection details of one request."""
    with Session(client_identifier="chrome_152", timeout=20) as s:
        r = s.get(f"{BASE}/get")
        fp = r.fingerprint
        print("protocol:", r.used_protocol)
        print("JA4:   ", fp["ja4"])
        print("JA3:   ", fp["ja3"])
        print("Akamai:", fp["akamai_fingerprint"])

        keys = ("remote_address", "tls_version", "tls_cipher")
        print("connection:", {k: r.connection_info.get(k) for k in keys})
        return fp


def compare_clients(chrome: dict) -> None:
    """Compare the Chrome fingerprint with a Firefox one."""
    with Session(client_identifier="firefox_147", timeout=20) as s:
        firefox = s.get(f"{BASE}/get").fingerprint

    # fingerprint_diff() compares two fingerprints field by field and returns
    # an empty list when they match. Chromium shuffles its TLS extensions on
    # every connection, so differences of kind "order" are expected noise.
    print("Chrome vs Firefox:")
    for d in fingerprint_diff(chrome, firefox):
        if d["kind"] != "order":
            print(f"  {d['field']}: {d['kind']}")


def export_and_clone() -> None:
    """Save a session setup and recreate it."""
    # export_profile() returns a JSON-safe dict with the profile, headers,
    # and TLS and HTTP options. Proxies and secrets are left out, so you can
    # store or share it.
    with Session(client_identifier="safari_ios_18_0", headers={"X-App": "1"}) as s:
        profile = s.export_profile()
    text = json.dumps(profile)

    # from_profile() accepts extra session options, such as a timeout.
    with Session.from_profile(json.loads(text), timeout=10) as clone:
        print("cloned:", clone.client_identifier, clone.headers["X-App"])


def trace_for_bug_report() -> None:
    """Print parts of a redacted trace of one request."""
    # trace() describes the request without secrets: query values, cookies,
    # credentials, and token-like headers are redacted, so the output is safe
    # to paste into an issue after you read it through.
    with Session(timeout=20) as s:
        r = s.get(
            f"{BASE}/get",
            params={"token": "secret"},
            headers={"Authorization": "Bearer secret"},
        )
        trace = r.trace()
        headers = dict(trace["request"]["headers"])
        print("trace url:", trace["request"]["url"])
        print("trace Authorization:", headers.get("Authorization"))


if __name__ == "__main__":
    chrome = show_fingerprint()
    compare_clients(chrome)
    export_and_clone()
    trace_for_bug_report()
