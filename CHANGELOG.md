# Changelog

All notable changes to this project are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] — 2026-12-09

### Changed
- The native library is built with Go 1.26 instead of Go 1.24, which no longer gets security fixes. The macOS wheel needs macOS 12 or later, because Go 1.26 does not run on macOS 11. Building from source needs Go 1.26 or later.

### Security
- The native library uses Go modules without known vulnerabilities in the code that tamamo calls: `andybalholm/brotli` 1.3.0, `klauspost/compress` 1.20.5, `golang.org/x/net` 0.64.0, `golang.org/x/text` 0.44.0, `golang.org/x/crypto` 0.60.0, and `cloudflare/circl` 1.6.5. With the old versions, a server could make tamamo allocate hundreds of megabytes for a small Brotli response, crash the Python process with a crafted zstd stream, or loop forever on invalid UTF-8.
- The standard library of Go 1.26 has fixes that Go 1.24 lacks, for example, `crypto/x509` rejects known compromised intermediate certificates.

## [0.2.0] — 2026-12-03

### Added
- `firefox_159` and `firefox_161` profiles, with HTTP/3, captured from Firefox 159.0 and 161.0.1. `Profiles.LATEST_FIREFOX` is `firefox_161`. Over QUIC, they leave version 2 out of the available versions, because tamamo cannot switch to it during the handshake.
- `describe()` reads the JA3, JA4, and Akamai fingerprints, the User-Agent, and the header order of a profile or a session from a request to a local server, without a network.

### Changed
- Firefox and Tor Browser profiles put `Content-Type`, `Content-Length`, `Origin`, `Alt-Used`, `Referer`, and `Cookie` where Firefox sends them, instead of after the profile's headers.

### Fixed
- The ClientHello of every `firefox_*` profile now matches stock Firefox of the same version, recorded from its first connection. Several profiles sent different cipher suites or extensions than the browser: `firefox_148` offered 19 cipher suites instead of 17, and `firefox_110`, `firefox_120`, `firefox_132`, `firefox_133`, and `firefox_135` lacked the session ticket and PSK key exchange modes extensions.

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

[0.2.1]: https://github.com/yokai7482/tamamo/releases/tag/v0.2.1
[0.2.0]: https://github.com/yokai7482/tamamo/releases/tag/v0.2.0
[0.1.0]: https://github.com/yokai7482/tamamo/releases/tag/v0.1.0
