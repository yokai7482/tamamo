"""Proxies: route requests through an HTTP or SOCKS5 proxy.

This example shows how to:

* Set a proxy for every request of a session.
* Send one request directly or through a different proxy.
* See which address the connection went to and how long the proxy
  handshake took.
* Handle proxy failures with ProxyError.

The example needs a proxy. Pass its URL in the PROXY environment variable
and run the example from the repository root:

    PROXY=socks5://USERNAME:PASSWORD@127.0.0.1:1080 python examples/proxies.py
    PROXY=http://USERNAME:PASSWORD@127.0.0.1:8080 python examples/proxies.py

By default the example talks to https://httpbin.org. To use another
httpbin-compatible server, set the HTTPBIN environment variable, for example
HTTPBIN=http://127.0.0.1:8080.
"""

import os
import sys

from tamamo import ProxyError, Session

BASE = os.environ.get("HTTPBIN", "https://httpbin.org")
PROXY = os.environ.get("PROXY")


def use_proxy(proxy: str) -> None:
    """Send requests through the proxy, then one directly."""
    # The session proxy is used for every request: TCP connections and, with
    # a socks5:// proxy, HTTP/3 over UDP too.
    with Session(proxy=proxy, timeout=20) as s:
        r = s.get(f"{BASE}/ip")
        info = r.connection_info
        print("via proxy:", r.json())
        print("  connected to", info["remote_address"])
        print("  proxy handshake took", info["timings"]["proxy"], "s")

        # proxy="" sends one request directly. proxy="URL" would send it
        # through another proxy instead.
        r = s.get(f"{BASE}/ip", proxy="")
        print("direct:", r.json())
        print("  connected to", r.connection_info["remote_address"])


def handle_proxy_failure() -> None:
    """Show the error raised when the proxy cannot be used."""
    # Proxy failures such as a refused connection or wrong credentials raise
    # ProxyError. It is a subclass of ConnectError, so code that already
    # handles connection errors handles proxy errors too.
    try:
        with Session(proxy="socks5://127.0.0.1:9", timeout=5) as s:
            s.get(f"{BASE}/ip")
    except ProxyError as e:
        print(f"ProxyError: kind={e.kind} retryable={e.retryable}")


if __name__ == "__main__":
    if not PROXY:
        sys.exit(
            "Set PROXY to a proxy URL, for example:\n"
            "PROXY=socks5://127.0.0.1:1080 python examples/proxies.py"
        )
    use_proxy(PROXY)
    handle_proxy_failure()
