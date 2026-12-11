# tamamo documentation

Learn how to send HTTP requests from Python that look like a real browser or app on the wire, from the TLS handshake to the header order.

## Get started

If you are new to tamamo, start with these pages.

* [Quickstart for tamamo](quickstart.md): install tamamo and send your first requests with sessions, profiles, and request bodies.
* [About tamamo](about-tamamo.md): how tamamo works and what a browser fingerprint consists of.
* [Installing tamamo](installation.md): supported platforms, building from source, and loading your own native library.

## Use tamamo

These pages cover everyday tasks in detail.

* [Recipes for common tasks](recipes.md): short, task-based code samples to copy and adapt.
* [Sessions](sessions.md): sync and async sessions, threads, cancellation, and closing.
* [Making requests](requests.md): parameters, headers, request bodies, file uploads, and redirects.
* [Working with responses](responses.md): status, headers, body, streaming, history, and connection details.
* [Cookies](cookies.md): the cookie jar, per-request cookies, and importing and exporting cookies.
* [Timeouts, retries, and errors](timeouts-and-errors.md): timeout settings, automatic retries, and the exception hierarchy.
* [Using proxies](proxies.md): HTTP, HTTPS, and SOCKS proxies, including HTTP/3 through SOCKS5, Digest and NTLM authentication, and proxies from the environment.

## Fingerprints

These pages explain how to choose and control what tamamo sends on the wire.

* [Browser and app profiles](profiles.md): the available profiles, operating systems, and default headers.
* [Where the Apple profiles come from](provenance.md): which layer of each Safari and URLSession profile was recorded, from which device, and which is taken from another version.
* [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md): protocol selection, ALPN, h2c, and QUIC.
* [Custom TLS fingerprints](custom-tls.md): build a ClientHello from a JA3 string and low-level TLS and HTTP/2 options.
* [Diagnostics and fingerprint checks](diagnostics.md): read the JA3, JA4, and Akamai fingerprints, compare them, and trace requests.

## Reference and troubleshooting

Use these pages when something doesn't behave as you expect.

* [Known limitations](limitations.md): what tamamo doesn't reproduce or support.
* [Examples](../examples/README.md): runnable scripts for common workflows.

## Contribute

These pages are for people who work on tamamo itself.

* [Developing tamamo](development.md): build the native library, run the tests, and update the vendored code.
* [Contributing to tamamo](../CONTRIBUTING.md): how to report bugs, share fingerprint captures, and open pull requests.

## Further reading

* [tamamo on PyPI](https://pypi.org/project/tamamo/)
* [Changelog](../CHANGELOG.md)
