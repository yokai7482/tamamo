# Command line

Send a request from the shell that looks like a real browser or app on the wire: the `tamamo` command takes curl's options and sends the request with a tamamo profile.

## About the command line

The package installs the `tamamo` command, and `python -m tamamo` runs the same program. Each run sends one request with one [session](sessions.md): the TLS handshake, the HTTP/2 or HTTP/3 settings, and the headers come from the profile, by default the latest Chrome, `chrome_160`. The options have curl's names where curl has the option, so most curl command lines work after you replace `curl` with `tamamo`. The body goes to standard output as bytes and is streamed, so a large download does not fill the memory. Errors go to standard error as `tamamo: (code) message`, with curl's exit codes.

```shell
tamamo https://httpbin.org/get
python -m tamamo -p firefox_162 https://httpbin.org/headers
```

## Examples

Show the response headers, or only the headers:

```shell
tamamo -i https://httpbin.org/get
tamamo -I https://httpbin.org/get
```

Send a form, JSON, or a file:

```shell
tamamo -d name=tamamo -d lang=python https://httpbin.org/post
tamamo --json '{"name": "tamamo"}' https://httpbin.org/post
tamamo -F "note=hello" -F "upload=@report.pdf;type=application/pdf" https://httpbin.org/post
```

Replace a header of the profile, remove one, and see what was sent:

```shell
tamamo -v -H "Accept-Language: de-DE" -H "Sec-Fetch-User:" https://httpbin.org/headers
```

Follow redirects, keep the cookies in a file, and print the status:

```shell
tamamo -L -b cookies.txt -c cookies.txt -o page.html -w "%{http_code} %{url_effective}\n" https://example.com/login
```

Fail in a script when the server answers with an error status:

```shell
tamamo -sSf https://example.com/api/health || echo "down: exit $?"
```

Print what a profile sends, and list the profiles:

```shell
tamamo --describe -p safari_ios_27_2
tamamo --list-profiles
```

Compare the TCP SYN with the OS that a profile claims, from this host's settings or from a SYN echo server:

```shell
tamamo --tcp-fingerprint -p safari_ios_27_2
tamamo --tcp-fingerprint -p chrome_160 -x socks5://127.0.0.1:1080 http://203.0.113.5:8080/
```

## curl options

| Option | What it does |
| --- | --- |
| `URL`, `--url URL` | The URL. One URL per run. Without a scheme, `http://` is assumed, as in curl. |
| `-X`, `--request METHOD` | The request method. The default is `GET`, `POST` with a body, and `HEAD` with `-I`. |
| `-H`, `--header LINE` | `"Name: value"` sets a header. A header that the profile sends is replaced at its position in the profile's order. `"Name:"` removes the header, `"Name;"` sends it with an empty value, and `@FILE` reads one header per line. `-H` wins over `-A`, `-e`, `-u`, and the defaults of `-d` and `--json`. |
| `-d`, `--data`, `--data-ascii DATA` | Request body. Several are joined with `&`. `@FILE` reads a file and `@-` reads standard input, both without CR and LF. The default `Content-Type` is `application/x-www-form-urlencoded`. |
| `--data-raw DATA` | Like `-d`, but `@` has no special meaning. |
| `--data-binary DATA` | Like `-d`, but `@FILE` is sent unchanged. |
| `--data-urlencode DATA` | `TEXT`, `=TEXT`, `NAME=TEXT`, `@FILE`, or `NAME@FILE`, percent-encoded. |
| `--json DATA` | JSON body, like `--data-binary`, with `Content-Type: application/json` and `Accept: application/json`, as in curl 7.82 and later. Several are joined without a separator. |
| `-F`, `--form NAME=VALUE` | A multipart field, in command-line order. `NAME=@FILE` uploads a file, with optional `;type=` and `;filename=`; without `type=` the type is guessed from the file name. `NAME=<FILE` sends the content of a file as a field. A text field takes `;type=` and `;filename=` too, and a value in double quotes, such as `NAME="a;b"`, may contain `;`. Uses tamamo's [file uploads](requests.md#upload-files). |
| `--form-string NAME=VALUE` | A multipart field whose value is taken literally. |
| `-G`, `--get` | Puts the `-d` data into the query string and sends `GET`. |
| `-o`, `--output FILE` | Writes the body to a file. `-` means standard output. |
| `-O`, `--remote-name` | Writes the body to a file named like the last path segment of the URL, not percent-decoded. |
| `-D`, `--dump-header FILE` | Writes the response headers to a file. `-` means standard output. |
| `-i`, `--include` | Outputs the response headers before the body: with `-L`, the headers of every response. |
| `-I`, `--head` | Sends `HEAD` and outputs the headers only. |
| `-L`, `--location` | Follows redirects. Without `-L`, a redirect response is the result, as in curl. |
| `--max-redirs N` | With `-L`, fails with exit code 47 after more than `N` redirects. `-1` means tamamo's limit. |
| `-x`, `--proxy URL` | Proxy URL, `http://` when it has no scheme. `""` means direct connections, without the proxy environment variables. See [Using proxies](proxies.md). |
| `--noproxy HOSTS` | Comma-separated hosts that bypass the proxy. See [Bypass the proxy for some hosts](proxies.md#bypass-the-proxy-for-some-hosts). |
| `-k`, `--insecure` | Does not verify the server's certificate. |
| `--cacert FILE` | PEM bundle of the CAs to trust instead of the system store. See [Trust a private CA](sessions.md#trust-a-private-ca). |
| `-E`, `--cert FILE`, `--key FILE` | Client certificate and its key, PEM files, the key unencrypted. See [Authenticate with a client certificate](sessions.md#authenticate-with-a-client-certificate). |
| `-m`, `--max-time SECONDS` | Limit for the whole transfer, body included. `0` means no limit, the default. |
| `--connect-timeout SECONDS` | Limit for DNS, TCP, proxy, and TLS. The default is 300 seconds, as in curl. |
| `--max-filesize BYTES` | Fails with exit code 63 when the decoded body is larger. |
| `-A`, `--user-agent TEXT` | Replaces the profile's `User-Agent`. `-A ""` removes it. |
| `-e`, `--referer URL` | Sets `Referer`. |
| `-b`, `--cookie DATA` | `"name=value; name2=value2"` is sent with the request, as [cookies of one request](cookies.md#send-cookies-with-one-request). A value without `=` is a cookie file in Netscape or JSON format to start from; a missing file is no error, as in curl. |
| `-c`, `--cookie-jar FILE` | Writes the cookies of the session to a file in Netscape format at the end. `-` means standard output. See [Cookie file formats](cookies.md#cookie-file-formats). |
| `-u`, `--user USER[:PASSWORD]` | Basic authentication. Without `:PASSWORD`, the password is asked for. |
| `--compressed` | Accepted and ignored: tamamo always asks for compressed bodies the way the profile does and always decodes them. |
| `--http1.1`, `--http2`, `--http3`, `--http3-only` | Requires that HTTP version. Without them, the profile chooses, as the browser does. See [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md#about-protocol-selection). |
| `-s`, `--silent` | No error messages and warnings. |
| `-S`, `--show-error` | Error messages even with `-s`. |
| `-f`, `--fail` | Exit code 22 and no output for an HTTP status of 400 or higher. |
| `--fail-with-body` | Like `-f`, but outputs the body. |
| `-v`, `--verbose` | Writes the request as sent and the response headers to standard error. See [Verbose output](#verbose-output). |
| `-w`, `--write-out FORMAT` | Prints `FORMAT` after the transfer, also after an error. `@FILE` reads it from a file. See [Write-out variables](#write-out-variables). |
| `--resolve HOST:PORT:ADDR[,ADDR]` | Connects to these addresses for `HOST`. See [Resolve host names yourself](proxies.md#resolve-host-names-yourself). |
| `--doh-url URL` | Resolves host names with this DNS-over-HTTPS server. |

## tamamo options

| Option | What it does |
| --- | --- |
| `-p`, `--profile NAME` | The browser or app profile, for example `firefox_162` or `safari_ios_27_2`. The default is `chrome_160`. See [Profile list](profiles.md#profile-list). |
| `--list-profiles` | Prints the profile names, one per line. With `-v`, each line also has the profile's `User-Agent` after a tab. |
| `--describe` | Prints what the profile sends as JSON: JA3, JA4, the HTTP/2 fingerprint, and the request headers in wire order. Takes `-p`, `-H`, `-A`, `-e`, `-u`, `--http1.1`, and `--http2`, and no URL. See [`describe()` reference](diagnostics.md#describe-reference). |
| `--tcp-fingerprint` | Compares the TCP SYN with the OS that the profile claims and prints a report. Without a URL, nothing is sent, and the report shows the SYN that this host is expected to send. A URL names a SYN echo server, such as `scripts/syn_echo.py`, and one request goes to it with the other options, such as `-x`. See [Check the TCP/IP fingerprint](diagnostics.md#check-the-tcpip-fingerprint). |
| `--tcp-fingerprint-json` | The same report as JSON. See [`tcp_fingerprint()` reference](diagnostics.md#tcp_fingerprint-reference). |
| `--tcp-syn OS` | Sends the TCP SYN of `OS`: `profile` (the OS that the profile claims), `windows`, `macos`, `ios`, `linux`, or `android`. Windows only, with the WinDivert driver and administrator rights, and not through a proxy. With `--tcp-fingerprint`, the report shows that SYN. See [Send the TCP SYN of another OS](tcp-syn.md). |
| `-V`, `--version` | Prints the tamamo version, the Python version, and the native library with its Go version and build revision. |

## Verbose output

With `-v`, tamamo writes to standard error, after the response headers arrive:

* `*` lines: the profile, the address that tamamo connected to and whether the connection was reused, the TLS version, cipher, ALPN protocol, JA4 and JA3 hash, and the HTTP/2 fingerprint. See [Connection information fields](responses.md#connection-information-fields).
* `>` lines: the request as tamamo sent it, the headers in wire order. Over HTTP/1.1 the request line comes first; over HTTP/2 and HTTP/3 the pseudo-headers such as `:method` carry it.
* `<` lines: the status line and the response headers. With `-L`, each redirect response comes first.

## Write-out variables

| Variable | Value |
| --- | --- |
| `%{http_code}`, `%{response_code}` | Status code of the last response, `000` without a response. |
| `%{http_version}` | `1.1`, `2`, or `3`. |
| `%{url_effective}` | URL of the last response. |
| `%{url}` | URL from the command line. |
| `%{scheme}` | `HTTP` or `HTTPS`. |
| `%{num_redirects}` | Number of redirects followed. |
| `%{redirect_url}` | Target of a redirect that was not followed. |
| `%{content_type}` | `Content-Type` of the response. |
| `%{header{NAME}}` | A response header. |
| `%{size_download}` | Bytes of the decoded body written. |
| `%{time_total}` | Seconds from sending the request to the end of the body. |
| `%{time_connect}`, `%{time_starttransfer}` | Seconds tamamo spent connecting, and until the first response byte. |
| `%{remote_ip}`, `%{remote_port}`, `%{local_ip}`, `%{local_port}` | Addresses of the connection. |
| `%{exitcode}`, `%{errormsg}` | Exit code and error message. |
| `%{profile}`, `%{ja4}` | tamamo only: the profile and the JA4 fingerprint of the TLS connection. |

`\n`, `\r`, `\t`, and `\\` are escapes, and `%%` is a percent sign.

## Differences from curl

* Requests look like the profile's browser or app, not like curl: the TLS handshake, the HTTP/2 settings, and the default headers such as `User-Agent`, `Accept`, and `sec-ch-ua` come from the profile. The body is always decoded, so `--compressed` changes nothing, and `%{size_download}` counts decoded bytes.
* `-L` follows redirects the way a browser does: see [Redirect behavior](requests.md#redirect-behavior). A `301` or `302` turns `POST` into `GET`, a `303` turns every method except `HEAD` into `GET`, even with `-X`, and `Authorization` is removed on a redirect to another host. Cookies that the server sets are kept for the following redirects without `-b` or `-c`.
* The redirect limit of tamamo is 20, the Fetch standard's, where curl's default is 50. tamamo follows redirects in its native layer, so `--max-redirs` with a number from 1 to 19 is checked after the redirects were followed: the extra requests were sent. `--max-redirs 0` does not follow at all.
* `-H` with the name of a profile header replaces it at the profile's position, and a second `-H` with the same name replaces the first instead of adding a second line.
* `-i` and `-v` show the standard reason phrase, such as `OK`, not the server's, and the headers sorted by name with canonical capitalization, lower case over HTTP/2 and HTTP/3.
* `-v` prints after the response headers arrive, not while connecting, and shows the request headers of the last request only, not of the redirects before it.
* `--http2`, `--http3`, and `--http3-only` require the protocol and fail if the server does not speak it, where curl falls back. A profile whose client never speaks that protocol is refused with exit code 2. There is no `--http1.0`.
* `--resolve` applies the addresses to every port of the host, so a redirect to another port of the same host goes to them too; entries that remove a name, with `-`, are not supported.
* `-b` and `-c` read and write tamamo's cookie files: Netscape format, which curl uses, or JSON. Cookies given as a `name=value` string are not written to the `-c` file, as in curl.
* `-E` takes no passphrase: there is no `FILE:PASSWORD` form, and the key must be unencrypted PEM.
* `-d @FILE` with a file that cannot be read fails with exit code 26, where curl warns and sends an empty body.
* `-p` means `--profile`. In curl it means `--proxytunnel`; tamamo always tunnels HTTPS through an HTTP proxy with `CONNECT`.
* `-m` is checked between the chunks of a streamed body, so a body that stalls is stopped after up to one more `-m` interval.
* Not supported: more than one URL, URL globbing, uploads with `-T`, the progress meter, `.curlrc`, and `-K` config files.

## Exit codes

| Code | Meaning | tamamo error |
| --- | --- | --- |
| 0 | Success, including an HTTP error status without `-f`. | |
| 1 | Unsupported URL scheme, or the server does not speak the HTTP version that the options require. | `InvalidRequestError`, `ProtocolError` |
| 2 | Invalid command line, unknown profile, conflicting options, or the native library cannot load. | `SessionConfigurationError` |
| 3 | Malformed URL. | `InvalidRequestError` |
| 5 | The proxy's host name could not be resolved. | `ProxyError` |
| 6 | The host name could not be resolved. | `ConnectError` with kind `dns` |
| 7 | The connection to the host or the proxy failed. | `ConnectError`, `ProxyError` |
| 8 | With `--tcp-fingerprint`, the reply of the echo server is not a SYN report. | |
| 18 | The connection closed in the middle of the body. | `ConnectionClosed` |
| 22 | HTTP status of 400 or higher with `-f` or `--fail-with-body`. | |
| 23 | The output could not be written, or `-O` found no file name in the URL. | |
| 26 | A file of `-d`, `-F`, or `-H` could not be read. A `-b` or `-w` file that cannot be read is a warning. | |
| 28 | A timeout expired. | `Timeout` and its subclasses |
| 35 | The TLS handshake failed. | `TLSError` |
| 42 | The request was cancelled. | `RequestCancelled` |
| 43 | An invalid method or header. | `InvalidRequestError` |
| 47 | Too many redirects, or more than `--max-redirs`. | `TooManyRedirects` |
| 52 | The connection closed before the response headers. | `ConnectionClosed` |
| 56 | The connection broke, or another request error. | `ConnectionClosed`, `RequestError` |
| 60 | The server's certificate failed verification. | `TLSError` |
| 63 | The body is larger than `--max-filesize`. | `ResponseTooLarge` |
| 97 | The proxy refused the tunnel or the credentials. | `ProxyError` |
| 130 | Interrupted with Ctrl+C. | |

tamamo's error classes are coarser than curl's codes in two places, so the native error text decides: a `ProxyError` maps to 5, 7, or 97, and a `TLSError` maps to 35 or 60. For the error classes and kinds, see [Error kinds](timeouts-and-errors.md#error-kinds).

## Further reading

* [Making requests](requests.md)
* [Browser and app profiles](profiles.md)
* [Diagnostics and fingerprint checks](diagnostics.md)
