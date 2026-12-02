# Changelog

All notable changes to this project are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-12-02

First release.

### Added
- 93 browser and app profiles that set the TLS ClientHello, the HTTP/2 settings, and the default headers, with HTTP/3 over QUIC for 53 of them.
- `Session` and `AsyncSession` over HTTP/1.1, HTTP/2, HTTP/3, and h2c.
- HTTP, HTTPS, SOCKS4, and SOCKS5 proxies.
- Custom TLS fingerprints from a JA3 string.
- A cookie jar that saves to and loads from JSON and Netscape `cookies.txt` files.
- Automatic retries, typed errors, streaming, and separate connect, read, write, and total timeouts.
- The JA3, JA4, and Akamai fingerprints of every request on its response.
- Wheels for Windows x64, Linux x86_64 and aarch64, and macOS (universal2), for Python 3.11 and later.

[0.1.0]: https://github.com/yokai7482/tamamo/releases/tag/v0.1.0
