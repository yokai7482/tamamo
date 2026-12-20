# Examples

The scripts in this folder are complete, commented programs that show common tamamo tasks. Run them to see how a feature behaves, or copy them as a starting point for your own code.

## Available examples

Each script focuses on one area of the library. The related article explains the same feature in more detail.

| Script | What it shows | Related article |
|---|---|---|
| [quickstart.py](quickstart.py) | One-shot requests, sessions, query parameters, JSON and form bodies, status codes, and redirects | [Making requests](../docs/requests.md) |
| [async_requests.py](async_requests.py) | `AsyncSession` with concurrent requests, a concurrency limit, per-request timeouts, and cancellation | [Sessions](../docs/sessions.md) |
| [profiles_and_headers.py](profiles_and_headers.py) | Choosing a profile and operating system, default headers, adding, removing, and ordering headers, overriding `sec-ch-ua` with `sec_ch_ua()`, and the okhttp header style | [Browser and app profiles](../docs/profiles.md) |
| [cookies.py](cookies.py) | The session cookie jar, cookies set by hand, per-request cookies, and saving and loading cookie files with `CookieJar.save()` and `CookieJar.from_file()` | [Cookies](../docs/cookies.md) |
| [streaming_download.py](streaming_download.py) | Streaming a download to a file, limiting the body size with `max_content_size`, and async streaming | [Working with responses](../docs/responses.md) |
| [upload_files.py](upload_files.py) | Multipart file uploads with form fields, and `encode_multipart()` | [Making requests](../docs/requests.md) |
| [errors_and_retries.py](errors_and_retries.py) | Exception types and their attributes, built-in retries with `tamamo.Retry`, split timeouts with `tamamo.TimeoutConfig`, and a hand-written retry loop | [Timeouts, retries, and errors](../docs/timeouts-and-errors.md) |
| [proxies.py](proxies.py) | A session proxy, a different proxy or no proxy for one request, connection details, and `ProxyError` | [Using proxies](../docs/proxies.md) |
| [fingerprint.py](fingerprint.py) | JA3, JA4, and Akamai fingerprints, `fingerprint_diff()`, profile export and import, and a redacted trace for a bug report | [Diagnostics and fingerprint checks](../docs/diagnostics.md) |
| [custom_ja3.py](custom_ja3.py) | A custom ClientHello from a JA3 string, with the remaining TLS and HTTP/2 options taken from Chrome or set to match Firefox | [Custom TLS fingerprints](../docs/custom-tls.md) |

## Requirements

To run the examples, you need:

* A clone of the tamamo repository, which contains the examples and the local test server.
* tamamo installed in your Python environment, or the repository root on `PYTHONPATH`. For more information, see [Installing tamamo](../docs/installation.md).
* Access to `https://httpbin.org`, or the local test server described in [Run the examples without internet access](#run-the-examples-without-internet-access).
* For `proxies.py` only, an HTTP or SOCKS5 proxy.

## Run an example

Run each script from the repository root.

```shell
python examples/quickstart.py
```

`proxies.py` reads the proxy URL from the `PROXY` environment variable and exits with a message if it is not set. Replace `USERNAME`, `PASSWORD`, `PROXY-HOST`, and `PORT` with the details of your proxy.

```shell
PROXY=socks5://USERNAME:PASSWORD@PROXY-HOST:PORT python examples/proxies.py
```

In PowerShell, set the variable first.

```powershell
$env:PROXY = "http://USERNAME:PASSWORD@PROXY-HOST:PORT"
python examples/proxies.py
```

## Run the examples without internet access

By default, the examples send requests to `https://httpbin.org`. The repository includes a small httpbin replacement for tests, and every example reads the server address from the `HTTPBIN` environment variable.

1. In a separate terminal, start the local server from the repository root. The argument is the port to listen on.

   ```shell
   python tests/httpbin_local.py 8080
   ```

1. Run an example with `HTTPBIN` pointing to the local server.

   ```shell
   HTTPBIN=http://127.0.0.1:8080 python examples/quickstart.py
   ```

   In PowerShell, set the variable first.

   ```powershell
   $env:HTTPBIN = "http://127.0.0.1:8080"
   python examples/quickstart.py
   ```

The local server uses plain HTTP/1.1 without TLS, so the connection details that `fingerprint.py` prints have no TLS version or cipher.

## Test the examples

The test suite runs every example from start to finish against the local server, so the examples stay in step with the library. To run only these tests, run this command:

```shell
python -m pytest -q tests/test_examples.py
```

For more information about the test suite, see [Developing tamamo](../docs/development.md).

## Further reading

* [tamamo documentation](../docs/index.md)
