"""Custom TLS fingerprints: build a ClientHello from a JA3 string.

This example shows how to:

* Send a TLS ClientHello described by a JA3 string, with every part that JA3
  does not describe taken from Chrome.
* Set those remaining parts yourself, including the HTTP/2 settings, to get a
  Firefox-like client.
* Check the result with Response.fingerprint.

Run it from the repository root:

    python examples/custom_ja3.py

By default the example talks to https://httpbin.org. To use another
httpbin-compatible server, set the HTTPBIN environment variable, for example
HTTPBIN=http://127.0.0.1:8080.
"""

import os

from tamamo import Session

BASE = os.environ.get("HTTPBIN", "https://httpbin.org")

# A JA3 string fixes the TLS version, cipher suites, extensions, supported
# groups, and point formats. This one is Firefox's.
JA3 = (
    "771,"
    "4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-49161-49171"
    "-49172-156-157-47-53,"
    "0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037,"
    "4588-29-23-24-25-256-257,"
    "0"
)

# Everything JA3 leaves out, written out explicitly: Firefox's signature
# algorithms, key shares, certificate compression, and HTTP/2 connection
# preface (SETTINGS, window update, and pseudo-header order).
FIREFOX_LIKE = dict(
    ja3_string=JA3,
    # Firefox sends its extensions in a fixed order; Chrome shuffles them.
    random_tls_extension_order=False,
    supported_signature_algorithms=[
        "ECDSAWithP256AndSHA256",
        "ECDSAWithP384AndSHA384",
        "ECDSAWithP521AndSHA512",
        "PSSWithSHA256",
        "PSSWithSHA384",
        "PSSWithSHA512",
        "PKCS1WithSHA256",
        "PKCS1WithSHA384",
        "PKCS1WithSHA512",
        "ECDSAWithSHA1",
        "PKCS1WithSHA1",
    ],
    key_share_curves=["X25519MLKEM768", "X25519", "P256"],
    supported_versions=["1.3", "1.2"],
    alpn_protocols=["h2", "http/1.1"],
    cert_compression_algos=["zlib", "brotli", "zstd"],
    h2_settings={
        "HEADER_TABLE_SIZE": 65536,
        "INITIAL_WINDOW_SIZE": 131072,
        "MAX_FRAME_SIZE": 16384,
        "NO_RFC7540_PRIORITIES": 1,
    },
    connection_flow=12517377,
    pseudo_header_order=[":method", ":path", ":authority", ":scheme"],
)


def ja3_with_chrome_defaults() -> None:
    """Use only a JA3 string and let tamamo fill in the rest."""
    # The signature algorithms, key shares, ALPN, HTTP/2 settings, and headers
    # come from Chrome, so the HTTP/2 (Akamai) fingerprint is still Chrome's.
    with Session(ja3_string=JA3, timeout=20) as s:
        r = s.get(f"{BASE}/get")
        print("JA3 sent:", r.fingerprint["ja3"])
        print("Akamai (Chrome defaults):", r.fingerprint["akamai_fingerprint"])


def fully_specified() -> None:
    """Set every TLS and HTTP/2 option to match Firefox."""
    with Session(**FIREFOX_LIKE, timeout=20) as s:
        r = s.get(f"{BASE}/get")
        print("Akamai (explicit):", r.fingerprint["akamai_fingerprint"])


if __name__ == "__main__":
    ja3_with_chrome_defaults()
    fully_specified()
