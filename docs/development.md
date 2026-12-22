# Developing tamamo

This page helps you work on tamamo itself. It covers the repository layout, building the native library, running the tests, updating the upstream modules and the profile fingerprints, and making a release.

## About the repository layout

tamamo is a Python package on top of a Go library. Python calls the native library through `ctypes`: a request is a JSON string, and the response is JSON with the body in base64. The library exports `tamamo_call`, `tamamo_cancel`, `tamamo_stream_read`, `tamamo_stream_close`, `tamamo_close`, `tamamo_free`, and `tamamo_debug_stats`.

```text
tamamo/                Python package
  __init__.py          Session classes, Response, exceptions, request building
  _headers.py          Headers, a case-insensitive ordered dict
  cookies.py           CookieJar (RFC 6265, public suffix list), JarCookie
  profiles.py          profiles, default headers, HTTP3_FINGERPRINTS, NO_HTTP3
  diagnostics.py       export_profile / from_profile, fingerprint_diff, describe, trace
  multipart.py         encode_multipart
go.mod, go.sum         Go module github.com/yokai7482/tamamo
native/                Go package native, the engine
  api.go               entry points with Go types, one per C export
  cshared/             the C library (tamamo.dll, .so, or .dylib): exports, async completions
  main.go              client creation, profiles, custom JA3, sessions
  customja3.go         Chrome defaults for custom JA3 sessions
  call.go              Call: request, body, streaming, JSON response
  describe.go          local TLS server for tamamo.describe()
  control.go           cancellation, stage timeouts, redirects, error kinds
  cookiejar.go         per-request RFC 6265 jar (Python snapshot + changes)
  plain.go             http://: HTTP/1.1 and h2c through the session transport
  okhttp.go            okhttp4 HTTP layer (header_style="okhttp")
  urlconnection.go     Android HttpURLConnection: TLS profiles and HTTP layer (header_style="urlconnection")
  wire.go              ClientHello recording for r.fingerprint, JA3/JA4/Akamai
  firefox.go           firefox_* ClientHellos from firefox_hellos.json
  firefox_hellos.json  ClientHellos captured from stock Firefox builds
  h3profiles.go/.json  HTTP/3 fingerprints captured from browsers
  third_party/         patched copies of upstream modules (packages of the tamamo module)
    versions.json      their upstream versions
    patches/           their changes to upstream
    upstream-tests/    changes and skips for the upstream tests
scripts/               build, wheel checks, fingerprint capture tools
tests/                 pytest tests (local servers, no network needed)
docs/                  documentation
examples/              runnable example scripts
```

## Set up a development environment

You need these tools:

* Python 3.11 or later.
* Go 1.26 or later. CI builds with Go 1.26.x.
* A C compiler for cgo: MinGW-w64 on Windows (`gcc` in `PATH`), gcc on Linux, or the Xcode Command Line Tools on macOS.

To set up the repository:

1. Build the native library. For more information, see [Build the native library](#build-the-native-library).
1. Install the package in editable mode with the test dependencies (pytest, pytest-asyncio, aioquic, h2, and pyOpenSSL):

   ```shell
   pip install -e ".[test]"
   ```

## Build the native library

The build script writes the library into the `tamamo/` package directory.

On Windows, run the PowerShell script. It uses the compiler in the `CC` environment variable, or `gcc` if `CC` is not set.

```powershell
./scripts/build-native.ps1            # writes tamamo/tamamo.dll
```

On Linux or macOS, run the shell script:

```shell
sh ./scripts/build-native.sh          # writes tamamo/tamamo.so or .dylib
```

On macOS, the script builds a universal2 library by default (`TAMAMO_MAC_ARCHS="arm64 amd64"`) with `MACOSX_DEPLOYMENT_TARGET=12.0`. For development, a single architecture builds faster:

```shell
TAMAMO_MAC_ARCHS=arm64 sh ./scripts/build-native.sh
```

After the build, use the package straight from the repository, or point tamamo at another library with the `TAMAMO_LIBRARY` environment variable:

```shell
TAMAMO_LIBRARY=/path/to/tamamo.so python -m pytest -q
```

## Run the tests

The Python tests start their own servers on `127.0.0.1` and need no network access.

```shell
python -m pytest -q                  # the full suite, local servers only
python -m pytest -q --run-online     # also the tests against httpbin.org
go test ./...                        # Go tests: QPACK, HTTP/3 fingerprints, ECH
```

The test servers cover every protocol and proxy type:

* HTTP/1.1 servers and a TLS ClientHello sniffer.
* HTTP/2 on raw frames: `tests/test_protocol.py::H2Server`.
* HTTP/3 on aioquic: `tests/h3raw.py` and `tests/test_http3.py::H3Server`. The HTTP/3 tests are skipped if aioquic is not installed.
* Proxies: HTTP CONNECT, and SOCKS5 with UDP ASSOCIATE in `tests/socks5udp.py`.
* A local httpbin for the examples: `tests/httpbin_local.py`.

## Check that a test catches a bug

A test for a bug fix must fail on the previous release and pass with the fix. To check this:

1. Create a worktree of the previous release:

   ```shell
   git worktree add ../old vVERSION
   ```

   Replace `VERSION` with the previous release number, such as `0.1.0`.
1. Build the native library in `../old`.
1. Run the new test against the old library. On Linux or macOS, run this command, with `tamamo.dylib` instead of `tamamo.so` on macOS:

   ```shell
   TAMAMO_LIBRARY=../old/tamamo/tamamo.so python -m pytest -q tests/TEST-FILE.py
   ```

   On Windows, run these commands in PowerShell:

   ```powershell
   $env:TAMAMO_LIBRARY = "..\old\tamamo\tamamo.dll"
   python -m pytest -q tests/TEST-FILE.py
   Remove-Item Env:TAMAMO_LIBRARY
   ```

   Replace `TEST-FILE` with the file that holds the test.

## Check the documentation

The documentation is English only. Two test files check it:

```shell
python -m pytest -q tests/test_docs.py tests/test_examples.py
```

* `tests/test_docs.py` checks that every relative link and every `#anchor` in a link exists, and that no tracked text file contains letters of a non-Latin script (the project is English only).
* `tests/test_examples.py` runs the scripts from `examples/` against a local httpbin, compiles every `python` block in the Markdown files, and checks relative links.

`README.md` is also the project description on PyPI, so its links are absolute (`https://github.com/yokai7482/tamamo/blob/main/...`). Other pages use relative links.

## Update the upstream modules

`fhttp`, `tls-client`, `utls`, `quic-go-utls`, `qpack`, and `websocket` are local copies in `native/third_party/<name>`. They are ordinary packages of the module `github.com/yokai7482/tamamo`, not modules with `replace` lines, because `replace` does not apply when another module imports tamamo. Their imports of each other use the local paths: `github.com/bogdanfinn/fhttp/http2` becomes `github.com/yokai7482/tamamo/native/third_party/fhttp/http2`. Each copy is the upstream module at the version given in `native/third_party/versions.json`, without `go.mod`, tests, and examples, with the import paths rewritten, plus the patch in `native/third_party/patches/<name>.patch`. A patch is a unified diff in upstream's import paths, and it also serves as the record for review. `websocket` has no changes: it is copied only because it imports `fhttp` and `utls`. `fhttp/http2/h2i` and `quic-go-utls/internal/mocks` are left out, because tamamo does not use them and they need extra modules.

```shell
python scripts/third_party.py check   # upstream + patch, no extra files (CI)
python scripts/third_party.py diff    # rebuild the patches from the copies
python scripts/third_party.py sync    # fresh upstream copies + the patches
```

To change upstream code:

1. Edit the file in `native/third_party/<name>/`.
1. Mark the change with a `// tamamo: ...` comment that gives the reason.
1. Run `python scripts/third_party.py diff` to rebuild the patch.
1. Run the upstream tests of the module (see below).
1. Commit both the copy and the patch.

The copies have no tests. `scripts/upstream_tests.py` runs the upstream test suites against them: for each module it builds a tree in a temporary directory from the upstream module with its tests, the patched copy, and `native/third_party/upstream-tests/<name>.patch`, the changes to upstream tests that follow tamamo's changes and tests of its own for the patched code, and runs `go test` on the packages that the patches touch. The tests in `native/third_party/upstream-tests/skips.json` are skipped, each with its reason: most fail on the upstream code too, a few are flaky on Windows and skipped only there, and a few race only under `--race`. tls-client runs only its tests that need no network.

```shell
python scripts/upstream_tests.py                          # all modules, about 4 minutes
python scripts/upstream_tests.py --modules quic-go-utls   # one module
python scripts/upstream_tests.py --race                   # with the race detector (needs cgo)
```

When a change breaks an upstream test on purpose, change the test in a kept tree (`--work DIR` keeps the trees in `DIR`), mark the change with a `// tamamo: ...` comment, and rebuild the test patches from it:

```shell
python scripts/upstream_tests.py --modules quic-go-utls --work tmp/up
# edit tmp/up/quic-go-utls/..._test.go
python scripts/upstream_tests.py diff --modules quic-go-utls --work tmp/up
```

To move a module to a new upstream version:

1. Change the version in `native/third_party/versions.json`.
1. Run `python scripts/third_party.py sync` to fetch fresh copies and apply the patches.
1. Run `python scripts/third_party.py check`, the tests, and `python scripts/upstream_tests.py`.

To check the native library for known vulnerabilities, as `govulncheck.yml` does in CI, run this in the repository root:

```shell
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
```

The result depends on the Go version that runs the command, because the standard library is checked too.

## Update profile fingerprints

The tests compare every build with reference fingerprints. When a profile changes on purpose, update the reference.

### Update the TLS, HTTP/2, and header references

To compare the TLS, HTTP/2, and header fingerprints with the reference, or to update the reference, run `scripts/profile_fixtures.py`. For more information, see [Diagnostics and fingerprint checks](diagnostics.md).

### Add a new browser release

Upstream's profiles end at `chrome_152`, `firefox_148`, `brave_146`, and `opera_91`, and tamamo's own Edge profiles at `edge_131`. Newer Chrome, Firefox, Edge, Brave, and Opera releases are captured from the release build: the first TLS ClientHello, the HTTP/2 preface of a page load, the HTTP/1.1 request, and the QUIC and HTTP/3 handshake. `scripts/browser_update.py` does every step on Windows x64 with 7-Zip:

```shell
pip install ".[test]" hpack cryptography
python scripts/browser_update.py check
python scripts/browser_update.py update --chrome 160 --firefox 162.0 --report report.md
python scripts/browser_update.py update --edge installed --brave 1.101.67 --opera 142.0.6098.45 --report report.md
```

`check` compares the current stable releases with tamamo's newest profile of each browser: Chrome for Testing's Stable channel, Firefox's `LATEST_FIREFOX_VERSION`, Edge Stable from `edgeupdates.microsoft.com`, Brave's latest GitHub release, and the newest build in Opera's download directory. `update` gets the builds and captures them. Chrome is the newest Chrome for Testing build of the milestone, Firefox, Brave, and Opera are downloaded release builds, and Edge is the Edge installed on the machine, which must have the major version asked for (`--edge installed` takes it as it is). Then `update`:

1. Adds the capture and the profile to `native/chrome_hellos.json` (Chrome, Edge, Brave, Opera) or `native/firefox_hellos.json`. Chrome and Brave get two profiles, `chrome_<milestone>` and `chrome_<milestone>_PSK`; Brave's are named after its Chromium version, `brave_159`. Edge's and Opera's are named after their own major version, `edge_159` and `opera_142`.
1. Adds the HTTP/3 capture to `native/h3profiles.json` and `profiles.HTTP3_FINGERPRINTS`.
1. Adds the navigation headers to `tests/fixtures/browser_headers.json`.
1. Adds the identifiers to `tamamo/profiles.py` and moves `Profiles.LATEST_CHROME` or `Profiles.LATEST_FIREFOX`. `LATEST_CHROME` is the default profile.
1. Updates the profile counts, the default, and the profile tables in the documentation, and the `[Unreleased]` section of `CHANGELOG.md`.
1. Rebuilds the native library, adds the new identifiers to `tests/fixtures/profiles.json`, and runs the tests that compare profiles with captures.

A new release keeps the HTTP/2 layer of the family's base profile: `chrome_152` for Chrome, Edge, Brave, and Opera, `firefox_148` for Firefox. If the capture's SETTINGS, WINDOW_UPDATE, pseudo-header order, or HEADERS priority differ from it, `update` stops before it changes anything: the release needs a Go profile in `extraProfiles` in `native/main.go`. Default headers are code in `tamamo/profiles.py`. If a release changes them, as Chrome 155 added `image/jxl` to `Accept`, `tests/test_browser_headers.py` fails and shows the difference.

Captures go to `--work`, by default `browser_update`. A second run with the same `--work` uses them again instead of capturing anew. The exit code is 0 when the tests pass, 1 when they fail, 2 when a step needs a hand edit, and 3 when nothing was added, for example because the release needs a Go profile; `--report` lists what changed and what needs a look. A release that needs a Go profile does not hold up the other browsers. The headless builds of Edge, Brave, and Opera send `HeadlessChrome/` in the User-Agent; the header reference stores the User-Agent that the browser sends with a window.

The `freshness` workflow runs `check` every Monday. When there is a newer release, it runs `update` on `windows-latest` and opens a pull request with the report as its description, a draft when `update` exits with 1 or 2: the tests fail, or a step needs a hand edit, also one of another browser in the same run. Edge is captured from the runner's installed Edge, so a new Edge major waits until the `windows-latest` image has it; `check` prints a notice meanwhile. A release source that fails, for example after an API change, opens an issue. For more information, see [CI workflows](#ci-workflows).

### Capture browser ClientHellos

`scripts/browser_hellos.py` is the capture step of `browser_update.py`. To capture a release again or by hand:

```shell
python scripts/browser_hellos.py capture 159.0 161.0.1 --out captures
python scripts/browser_hellos.py capture --browser chrome 160 --out captures
python scripts/browser_hellos.py capture --browser chrome 160 --alpn http/1.1 --out captures
python scripts/browser_hellos.py capture --browser brave 1.101.67 --out captures
python scripts/browser_hellos.py build captures --browser chrome --merge
```

`build --merge` adds the captures to `native/chrome_hellos.json` or `native/firefox_hellos.json` and keeps the profiles in them. The Firefox profiles of upstream versions are mapped to their captures in `PROFILES` in `scripts/browser_hellos.py`. Rebuild the native library afterwards, because the JSON files are embedded in it at build time. `tests/test_firefox_hellos.py` and `tests/test_chrome_hellos.py` compare each profile's ClientHello with its capture, field by field.

`build` keeps the first ClientHello of each version. The values that the browser changes on every connection, such as the random, the key shares, the GREASE values, the GREASE ECH payload, and Chrome's extension order, are generated for each handshake.

### Capture HTTP/3 and QUIC fingerprints

HTTP/3 fingerprints are captured from real browsers on Windows x64. To capture new recordings:

1. Install aioquic:

   ```shell
   pip install aioquic
   ```

1. Download the browser builds and capture the handshake. Run each browser twice to separate out the random fields:

   ```shell
   python scripts/h3_browsers.py chrome 133 144 --repeat 2 --out captures
   python scripts/h3_browsers.py firefox 147.0 --repeat 2 --out captures
   python scripts/h3_browsers.py opera 91.0.4516.77 --repeat 2 --out captures
   python scripts/h3_browsers.py chrome 116 --tag pq \
       --chrome-flag=--enable-features=PostQuantumKyber --out captures
   ```

1. Map the new captures to profiles in `PROFILE_SOURCES` in `scripts/h3_profiles.py`. The next step writes only the profiles listed there.
1. Build `native/h3profiles.json` and the `profiles.HTTP3_FINGERPRINTS` list:

   ```shell
   python scripts/h3_profiles.py captures --merge
   ```

   `--merge` keeps the captures that are already in `native/h3profiles.json` and replaces those with the same name. Without it, the file holds only the captures in the folder, and the phone and Simulator captures are lost.

   The script writes `tamamo/profiles.py` only when `--out` is the default `native/h3profiles.json`; with another `--out`, for example for a trial run, it leaves `tamamo/profiles.py` as it is and prints that `HTTP3_FINGERPRINTS` was not written. An `--out` that is the default file under another name, such as a hard link, counts as the default: the script writes `native/h3profiles.json` itself, so a hard link to it keeps the old contents.

1. Rebuild the native library, because `native/h3profiles.json` is embedded in it at build time. For more information, see [Build the native library](#build-the-native-library).
1. Run `tests/test_h3_fingerprints.py`. It checks each profile that has a capture against `native/h3profiles.json`.

`scripts/h3_browsers.py` downloads Chrome 113 and later from Chrome for Testing and older versions as Chromium snapshots at the release branch position. Firefox comes from archive.mozilla.org and Opera from get.geo.opera.com. The download cache is the `--cache` option or the `TAMAMO_BROWSER_CACHE` environment variable.

`scripts/h3_capture.py` is a recording server on aioquic. It decrypts the client's Initial packets and records the ClientHello, transport parameters, packet layout, HTTP/3 frames, and QPACK streams. To record another client, such as Safari or an app, run the server on its own, point the client at it, and press Ctrl+C to get the capture:

```shell
python scripts/h3_capture.py serve --port 4433
```

The server listens on `127.0.0.1` only, so the client must run on the same machine or reach the port through port forwarding.

### Capture an iPhone

The Safari, Chrome on iOS, and URLSession profiles are recorded from an iPhone with `scripts/device_capture.py`. The script runs a capture server on the local network. It records the ClientHello over TCP, the HTTP/2 preface and every request's headers in wire order, and the QUIC Initial packets, transport parameters, HTTP/3 SETTINGS, and headers over HTTP/3. To record a phone:

1. Install the dependencies:

   ```shell
   pip install aioquic h2 hpack cryptography
   ```

1. Allow inbound TCP ports 8080 and 8443 and UDP port 8443 in the firewall of the computer.
1. Start the server on the computer's address in the local network:

   ```shell
   python scripts/device_capture.py serve --ip <computer-address> --out captures
   ```

   The CA and its key stay in the `--state` directory, by default `capture-ca` in the current directory, so that the phone has to trust the CA only once. `.gitignore` leaves out `capture-ca` and `captures` in any directory of the checkout. On macOS and Linux, the script refuses a state directory of another user or one that other users can write to. On Windows, it does not check the permissions: Python 3.13 and later create a new state directory for the current user, SYSTEM, and administrators only, but an existing one keeps its permissions, often inherited from the drive, and the script prints a warning. To limit an existing directory to your account, run `icacls capture-ca /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"` in `cmd`.

1. On the phone, open `http://<computer-address>:8080/`. Download the certificate, install it, and turn on full trust for it in Settings > General > About > Certificate Trust Settings. The certificate is valid for 14 days and only for the computer's address.
1. Follow the Start link in Safari and in the other browsers that you want to record. Each page loads a stylesheet, an image, a script, a `fetch()` POST, and an XHR, and links to a second page.
1. To record more than one HTTP/3 connection, reload the page a few times with a pause of about 5 seconds. Start the server with `--quic-idle 3`, so that the server closes an idle QUIC connection and every reload opens a new one. With the default, 60 seconds, all reloads share one connection, and the capture has one QUIC handshake.
1. To record URLSession, run a Shortcuts action "Get Contents of URL" with the `/urlsession` address from the landing page.
1. Press Ctrl+C on the computer. To summarize a capture, run `python scripts/device_capture.py summary captures/capture-<time>.jsonl`.
1. Delete the certificate profile on the phone: Settings > General > VPN & Device Management.

To build HTTP/3 profiles from a phone capture, add the client's User-Agent pattern to `APPLE_CLIENTS` and map the capture to profiles in `PROFILE_SOURCES` in `scripts/h3_profiles.py`, then add the capture to `native/h3profiles.json`:

```shell
python scripts/h3_profiles.py --device captures/capture-<time>.jsonl --peer <phone-address> --merge
```

`--peer` keeps only the requests from the phone's address. `--merge` keeps the existing captures in the file. `--device` can be given more than once to combine several captures of one phone. Each log is read once, however it is given, for example relative or absolute, in another letter case or through a link. The logs are read in the order of their file names regardless of case, oldest first, and then of their full paths, whatever the order on the command line; a log given under several names, such as a hard link or another letter case, takes the place of the name that sorts first, and a symbolic link counts as its target; the entry of each client shows its first connection. Then rebuild the native library and run `tests/test_h3_fingerprints.py`.

To rebuild one capture and leave the others as they are, name it, or a profile that uses it, with `--only`. The option needs `--merge` and can be given more than once:

```shell
python scripts/h3_profiles.py --device captures/capture-<time>.jsonl --merge --only safari_ios_17_0
```

A capture that takes its transport parameter rotation or its QUIC layer from a capture of a URLSession command-line tool in the Simulator (`cfnetwork_sim_18` and `cfnetwork_sim_17_18`, the `LENDERS` in `SAME_STACK` and `COMPOSED`) needs that capture in the same logs, because these captures are not written to the file and cannot be named with `--only`. The Shortcuts URLSession captures from phones, such as `cfnetwork_ios_16`, are written to the file and can be named. A part taken from a capture that is in the file comes from the file; if the file lacks it, name that capture too. Without `--only` too, the script stops when a capture lacks the transport parameter rotation or the ClientHello with `server_name` and the other capture of its stack (`SAME_STACK`), which it takes them from, is neither in the logs nor in the file. A composed capture (`COMPOSED`) whose source is in neither is left out, and the last line names its profiles. A name that is neither a capture nor a profile stops the script, which suggests the closest names. For each rebuilt capture, the script prints what changed, or that it was added, and the profiles that use it, and it updates the entries of those profiles and `HTTP3_FINGERPRINTS`. A capture can come out different from other logs, because its entry shows the first connection, so pass the logs it was built from. The script also names the captures that take a part from a rebuilt one, so you can add them with `--only`. If the rebuild would also change other captures or profiles, the script names them and keeps them as they are. Its last line names the profiles that have no capture and the profiles that `--only` did not write although their capture is in the file.

`scripts/apple_capture.sh` records Safari and a URLSession client in every iOS Simulator runtime and on macOS without a device. It needs macOS with Xcode and sudo. The `apple-capture` workflow runs it on GitHub Actions on `capture/*` branches or by hand, and uploads the captures as artifacts; the `os` input picks the runner images, for example `gh workflow run apple-capture.yml -f os='["macos-15"]'`, and the `args` input passes more arguments to the script: `--no-sim` skips the Simulator, `--mac-rounds 5` opens the macOS Safari pages five times, each in a new Safari process, for more QUIC connections, and `--download 18.0,17.0` first fetches the iOS Simulator runtimes the runner image lacks, from Apple and without an account.

`scripts/android_capture.sh` records Chrome, okhttp 4.12 over the system Conscrypt, and HttpURLConnection in the Android Emulator. The okhttp and HttpURLConnection client, `scripts/android/OkCapture.java`, runs on the device with `app_process`, without an APK; `scripts/android/build_okcap.sh` builds it with a JDK and the Android SDK. The `android-capture` workflow runs the script on Ubuntu runners for each API level in the `api_levels` input, on `capture-android/*` branches or by hand, for example `gh workflow run android-capture.yml -f api_levels='[33, 36]'`, and uploads the captures as `captures-android-<api>` artifacts. Chrome is the version the system image ships, from Chrome 69 on API 24 to Chrome 133 on API 36. Chrome takes HTTP/3 with a user CA only for an origin forced to QUIC, so the script records HTTP/3 in an extra round with `--origin-to-force-quic-on`, marked `-forcequic`. All records come from 127.0.0.1, so tell the clients apart by the marker requests. The `args` input `--chromium-snapshot` also records the newest Chromium snapshot; it is experimental and works on API 36 only.

Both scripts change the machine or the emulator that they record on and undo the changes on exit, also after an error or Ctrl+C:

- `apple_capture.sh` adds `127.0.0.1 tamamo-capture.test` to `/etc/hosts`. For the macOS rounds, it adds the capture CA to the System keychain as a trusted root, unless the keychain already has it from an earlier run with `--state`. macOS asks for an administrator's password in a dialog, also under `sudo`, before it adds the CA's trust setting and again before it removes it, so run the macOS rounds in Terminal on the Mac, not over SSH. If the CA is not added, for example because you cancelled the dialog, the script stops before the Safari rounds with exit code 1. On exit, also after an error or Ctrl+C, the script removes the CA's trust setting and then the CA from the System keychain; if the trust setting cannot be removed, the CA stays too, and the warning gives the commands that remove them. If you press Ctrl+C while the dialog that adds the CA is open, cancel the dialog too, because it can stay open after the script ends, and an answer still counts; the script prints a warning with the command that removes the trust setting and exits with 3. In CI, when `CI` is set, nobody answers a dialog. GitHub-hosted runners add the CA without one and are discarded after the job, so the script leaves the CA and its trust setting there. On any other runner, the script does not add the CA: it stops before the macOS rounds with exit code 1, unless the System keychain already has the CA of `--state`. Use `--no-mac` there. Do not close the Terminal window during a run: the script then still tries to undo its changes, but `sudo` may fail without a terminal, and you do not see the warnings. They are also in `not-undone.txt` in the `OUT` directory. The script does not change the authorization rule `com.apple.trust-settings.admin`. If the rule is `allow`, for example because the `apple_capture.sh` of tamamo 0.6.1 set it, the script prints a warning at the start, whatever the options. See [If you ran apple_capture.sh from tamamo 0.6.1](#if-you-ran-apple_capturesh-from-tamamo-061). It removes the line that it added from `/etc/hosts` and leaves other changes to the file, and, last, deletes the simulator that it was recording in. Until it deletes the simulator, it ignores further Ctrl+C, and output to a closed pipe, such as a `tee` that Ctrl+C has ended, does not stop it; Ctrl+\ ends the command that it is waiting for, and the script goes on with the next step. Ctrl+C at a `sudo` password prompt during the undo still cancels that step, because `sudo` handles Ctrl+C itself while it reads the password; the script then prints a warning and exits with 3. Ctrl+C while it deletes the simulator stops the `simctl` command; if the simulator stays, the script prints a warning and exits with 3. The same goes for a simulator that Ctrl+C interrupted while it was being made, if the script cannot list the simulators to find it; the warning gives the command that deletes it. A relative `OUT` is taken from the directory that the script was started in, like `--state`. If a macOS Safari round does not finish, the script takes a screenshot only in CI, when `CI` is set, because on your own Mac it would show the whole screen. If a step cannot be undone, the script prints a warning and exits with 3. If the step is the keychain or `/etc/hosts`, it also keeps its work directory with the CA and a copy of `/etc/hosts` from before the run. The CA and its key stay in a new private directory that is deleted on exit; `--state DIR` keeps them in `DIR` instead, to use them again. `--download` takes versions such as `18.0` or, with Xcode 16.1 or later, builds such as `22A3351`, and warns about a runtime that is still missing after the download.
- `android_capture.sh` runs only on an emulator. On exit, it removes the user CA, Chrome's command line, and its files in `/data/local/tmp`, clears the debug app, puts the stay-awake setting back, revokes the notification permission that it granted, uninstalls the Chromium snapshot if it was not installed before, and ends `adb root` if `adbd` did not run as root before. During the undo, it ignores Ctrl+C and a closed output pipe, and, where `timeout` is installed, it gives up each `adb` command after 30 seconds. If a step of the undo fails or is given up, the script prints a warning that names what may be left on the emulator, such as the user CA, the Chromium snapshot with every runtime permission, or `adb root`, and the `adb` command that undoes it, and exits with 3. A Chromium snapshot that was installed before is replaced by the newest one and stays replaced; the script does not grant it the runtime permissions that `adb install -g` would grant. A new snapshot is installed with `adb install -g -R`; on an older system image whose `pm install` does not take `-R`, the install fails and the script does not uninstall anything. This was not tried on every API level. The CA and its key stay in a new private directory that is deleted on exit. The okhttp and HttpURLConnection clients need `timeout` from GNU coreutils; macOS does not have it, so install coreutils with Homebrew, which adds it as `gtimeout`, or pass `--no-okhttp`.

Both scripts exit with 3 if something could not be undone; the warnings say what is left and how to undo it by hand. `apple_capture.sh` exits with 1 on an error, and `android_capture.sh` exits with 1 when Chrome did not reach the end of its page or a client request failed.

The Simulator sends what an iPhone of the same iOS sends in TLS over TCP, HTTP/2, the headers, and the HTTP/3 layer: Safari 26.4 and 26.5 in the Simulator send the same TLS, HTTP/2 settings, and QUIC ClientHello as Safari 26.6 on an iPhone. Two things to know:

- From iOS 18 to 26.2, and on macOS 15, Network.framework ends the QUIC transport parameters with `0xff080808` (one byte), outside their rotation. iOS 16 and iOS 26.4 or later leave it out, in the Simulator and on a phone. `h3_profiles.py` keeps it and marks it `pinned`, so it stays last while the other parameters rotate.
- Safari 18 opens QUIC and TCP at once and, on a slow runner, keeps TCP. `apple_capture.sh` starts `device_capture.py` with `--tcp-delay-after-quic 2`, which holds the TLS handshake of a client that has just sent a QUIC ClientHello.

Safari on a Mac sends the same User-Agent on macOS 15 and 26, `Intel Mac OS X 10_15_7`. `h3_profiles.py` tells the two apart by the client name that `apple_capture.sh` reports to `/api/marker` before each round, `macos-safari-15.*` or `macos-safari-26.*` (`MARKER_CLIENTS`), and stores them as `safari_macos_15` and `safari_macos_26`.

A URLSession command-line tool is not an app: it offers TLS 1.0 and 1.1 and other HTTP/2 settings, so its captures only lend their transport parameter rotation and, to Safari 18.0, the QUIC layer (`LENDERS` in `h3_profiles.py`).

### If you ran apple_capture.sh from tamamo 0.6.1

The `scripts/apple_capture.sh` of tamamo 0.6.1 did not undo its changes to the Mac. A GitHub-hosted runner is discarded after the job, so this matters only on a Mac that you keep. What a run left depends on its options:

- Every run added `127.0.0.1 tamamo-capture.test` to `/etc/hosts` and kept the capture CA and its key in `$TMPDIR/tamamo-capture-ca`, or in `/tmp/tamamo-capture-ca` if `TMPDIR` was not set.
- On macOS 14 and earlier, a run without `--no-mac` set the authorization rule `com.apple.trust-settings.admin` to `allow` and did not restore it, so any process can still change the administrator trust settings without a password. macOS 14.7.5 and later versions of macOS 14 seem to ignore the stored rule, by public reports. macOS 15 and later refused the change: the run printed `NO (-60005)`, and the rule stayed as it was.
- On every macOS, a run without `--no-mac` left the capture CA as a trusted root in the System keychain. The script made a new CA after about 13 days, so there can be several, and the name of each contains `tamamo capture`. If a macOS Safari round did not finish, the run took a screenshot of the whole screen, `macos-<n>.png` in `$OUT` if it was set, or else in `captures/` of the tamamo checkout, the directory above `scripts/`. The script changed to that directory first, so a relative `OUT` was taken from there too. The `.gitignore` of 0.6.1 did not leave out `captures/`.
- A run without `--no-sim` that was interrupted during a Simulator round left a simulator named `cap-<version>`, such as `cap-18.0`, that trusts the capture CA.

The current script warns when it finds the rule at `allow`. To undo the rest, run these commands in bash, in this order: in Terminal, type `bash` first, because zsh, the default shell of macOS, does not take a typed `#` as the start of a comment and stops at a `*` that matches no file. Type `exit` at the end to go back to zsh. The commands were written without a Mac to try them on, so read what each one prints before you go on.

1. Remove every capture CA from the System keychain. Run this in Terminal on the Mac, not over SSH: unless the rule is `allow` and macOS still uses it, macOS asks for an administrator's password in a dialog for each CA. The loop deletes a CA only if its trust setting was removed or it had none, so that no trust setting is left without its CA. Otherwise it prints `kept`, the SHA-1 of the CA, and the error, and goes on:

   ```shell
   d=$(mktemp -d)
   security find-certificate -a -c "tamamo capture" -p /Library/Keychains/System.keychain |
     awk -v d="$d" '/BEGIN CERTIFICATE/ { if (f) close(f); f = d "/ca-" (++n) ".pem" } f { print > f }'
   for f in "$d"/ca-*.pem; do
     [ -e "$f" ] || continue  # no CA found
     h=$(openssl x509 -in "$f" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')
     if e=$(sudo security remove-trusted-cert -d "$f" 2>&1); then
       sudo security delete-certificate -Z "$h" /Library/Keychains/System.keychain
     else
       case $e in
         *"could not be found in the keychain"*|*"No Trust Settings were found"*)  # it had none
           sudo security delete-certificate -Z "$h" /Library/Keychains/System.keychain ;;
         *) echo "kept $h: $e" ;;
       esac
     fi
   done
   rm -rf "$d"
   ```

   Then `security find-certificate -a -Z -c "tamamo capture" /Library/Keychains/System.keychain` lists the CAs that the loop kept, each with its SHA-1. The loop knows the two messages for a CA without a trust setting in English only. On a Mac in another language, it keeps such a CA: if the error says the same, delete the CA with `sudo security delete-certificate -Z <SHA-1> /Library/Keychains/System.keychain`. If you cancelled a dialog, or ran the loop over SSH, run the block again in Terminal on the Mac.
1. Remove the line from `/etc/hosts`, check that it is gone, and remove the CA's key:

   ```shell
   {  # bash reads all of it first, so that sudo does not take a pasted line as the password
     sudo sed -i '' '/^127\.0\.0\.1 tamamo-capture\.test$/d' /etc/hosts
     grep -n 'tamamo-capture\.test' /etc/hosts
     rm -rf "${TMPDIR:-/tmp}/tamamo-capture-ca" /tmp/tamamo-capture-ca
   }
   ```

   `grep` prints nothing when the line is gone. 0.6.1 did not check that `/etc/hosts` ended with a newline before it added the line, so the line can be glued to the entry before it, such as `::1 localhost127.0.0.1 tamamo-capture.test`, and `sed` misses it. If `grep` prints a line, edit the file with `sudo nano /etc/hosts`: remove `127.0.0.1 tamamo-capture.test` from that line and keep the other entry.
1. Delete the simulators named `cap-<version>`. Other simulators stay, also those that the current script names `cap-<version>-<suffix>` while it runs:

   ```shell
   xcrun simctl list devices -j | python3 -c '
   import json, re, sys
   for devices in json.load(sys.stdin)["devices"].values():
       for d in devices:
           if re.fullmatch(r"cap-[0-9.]+", d["name"]):
               print(d["udid"], d["name"])
   ' | while read -r udid name; do
     echo "deleting $name"
     xcrun simctl shutdown "$udid" 2>/dev/null
     xcrun simctl delete "$udid"
   done
   ```
1. Delete the screenshots, and do not commit them: they show the whole screen. In the tamamo checkout that you ran the script from, run `rm -f captures/macos-*.png`. If you set `OUT`, run `rm -f "$OUT"/macos-*.png` with that value, in the checkout if it was relative. The `.gitignore` of 0.6.1 did not leave out `captures/`, so run `git status` in the checkout before you commit, and commit nothing from `captures/`.
1. Restore the rule, if it is `allow`. Print it first:

   ```shell
   security authorizationdb read com.apple.trust-settings.admin
   ```

   If the output does not contain `<string>allow</string>`, the rule is not open: go on with the next step. If it does, print the default rule of the system:

   ```shell
   /usr/libexec/PlistBuddy -x -c "Print :rights:com.apple.trust-settings.admin" /System/Library/Security/authorization.plist
   ```

   If it prints a `<dict>` without `allow`, write it. `sudo` reads its password from the terminal, not from the pipe:

   ```shell
   /usr/libexec/PlistBuddy -x -c "Print :rights:com.apple.trust-settings.admin" /System/Library/Security/authorization.plist |
     sudo security authorizationdb write com.apple.trust-settings.admin
   ```

   If this prints `NO (-60005)`, macOS protects the rule, as macOS 15 and later do, and no command can restore it. macOS 15.4 and later do not use the stored rule, so there is nothing to restore. On macOS 15.0 to 15.3, update macOS before you go on.

   If `/System/Library/Security/authorization.plist` is missing, or the command that prints the default rule prints an error, do not write the rule. `security authorizationdb read com.apple.trust-settings.admin` shows the current rule; compare it with the output of the same command on a Mac with the same macOS version where 0.6.1 did not run. `created`, `modified`, and `version` can differ. If the other Mac's rule contains `allow`, do not use it. If anything else differs, save the output of the other Mac as `rule.plist`, copy that file to this Mac, and write it:

   ```shell
   sudo security authorizationdb write com.apple.trust-settings.admin < rule.plist
   ```
1. Last, reset the administrator trust settings. Skip this step if the Mac had macOS 15 or later every time that 0.6.1 ran, because the rule was never `allow` there. If it had macOS 14.7.5 or a later version of macOS 14 every time, the step is probably not needed either, because these seem to ignore the rule, but that was not checked. While the rule was `allow`, any process could add, change, or remove them without a password, and they do not show what an entry said before. So do not try to tell good entries from bad ones: remove them all, and set the ones that you need again. Do this after the step before, because the settings can change as long as the rule is open. If an organization manages the Mac, ask it first: its own roots and the certificates that it distrusts can be in these settings, and it may have to install them again. A development tool that made a local root can have an entry here too. List the entries, to know what to set again:

   ```shell
   t=$(mktemp -d)
   cert() {  # the certificate with the SHA-1 $1, as PEM
     { security find-certificate -a -Z -p
       security find-certificate -a -Z -p /System/Library/Keychains/SystemRootCertificates.keychain
     } | awk -v h="$1" '
       /^SHA-1 hash:/ { f = ($3 "" == h) }
       f && !n && /^-----BEGIN CERTIFICATE-----$/ { p = 1 }
       p { print }
       p && /^-----END CERTIFICATE-----$/ { p = 0; n = 1 }'
   }
   security trust-settings-export -d "$t/admin-trust.plist" &&
     plutil -extract trustList xml1 -o - "$t/admin-trust.plist" |
     sed -n 's#^[[:blank:]]<key>\([0-9A-Za-z]\{1,\}\)</key>$#\1#p' | while read -r h; do
       echo "$h"
       cert "$h" | openssl x509 -noout -subject -issuer -nameopt oneline 2>/dev/null || echo "  in no keychain"
       security find-certificate -a -Z -p /System/Library/Keychains/SystemRootCertificates.keychain |
         grep -qx "SHA-1 hash: $h" && echo "  a system root"
     done
   ```

   Each entry is the SHA-1 of a certificate. Below it are the subject and issuer of the certificate, with control characters escaped, or `in no keychain`, and `a system root` if it is one of the roots that come with macOS. Copy the list to a file before you go on: after the next block it cannot be made again. Use it only as a reminder: whoever makes a certificate picks its name, so a name that you know proves nothing. macOS trusts its own roots, and the certificates that were issued under them, without an entry, so an entry for one of these can have been a Never Trust: if you or your organization distrusted it, set Never Trust for it again below. An entry that should be there can also be missing, because a process could remove it. If the block prints `No Trust Settings were found`, there is nothing to remove: go on to setting again what you need. If it prints another error, go on with the next block, which does not read the old settings.

   Replace all the administrator trust settings with an empty list. macOS asks for an administrator's password in a dialog, so run this in Terminal on the Mac, not over SSH. If you cancel the dialog, nothing changes, and you can run the block again:

   ```shell
   printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' \
     '<plist version="1.0"><dict><key>trustList</key><dict/>' \
     '<key>trustVersion</key><integer>1</integer></dict></plist>' > "${t:?run the block that lists the entries first}/empty.plist" &&
     sudo security trust-settings-import -d "$t/empty.plist"
   ```

   To check, run `security trust-settings-export -d "$t/after.plist" && plutil -extract trustList xml1 -o - "$t/after.plist"`. The list that it prints at the end is an empty `<dict/>`, or it prints `No Trust Settings were found`.

   If the Terminal window closes on the way, type `bash` in a new one, run the block that lists the entries again, and go on where you were, with your copy of the list.

   Then set again only what you need, one certificate at a time. For a local root that a development tool made, run the tool's own install command again, such as `mkcert -install`.

   To trust a certificate of your organization again, take the file from the organization, and not from a keychain of this Mac. Write its full path between the quotes, because `~` does not work there. Compare the SHA-256 that this prints with the one that the organization gives you. If `openssl` cannot read the file, add `-inform der`:

   ```shell
   f='<certificate file>'
   openssl x509 -in "$f" -noout -subject -issuer -fingerprint -sha256
   ```

   If it is the same, trust the certificate. This trusts a root for every use; to trust it for TLS only, such as websites and mail servers, add `-p ssl` after `-d`, and repeat `-p` for other uses, such as `-p eap` for Wi-Fi. A root is a certificate whose `issuer` is the same as its `subject`; to trust another certificate, replace `trustRoot` with `trustAsRoot`:

   ```shell
   sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$f"
   ```

   To set Never Trust again for a system root that you or your organization distrusted, take it from this Mac by its SHA-1. Copy the SHA-1 of an entry that the list marks as `a system root`, between the single quotes. If the root is not in the list, `security find-certificate -a -Z -c '<name>' /System/Library/Keychains/SystemRootCertificates.keychain` prints its SHA-1. If that prints nothing, take the SHA-1 from the details of the certificate in Keychain Access. Check that the block prints the name of that root:

   ```shell
   cert '<SHA-1>' > "${t:?run the block that lists the entries first}/deny.pem" &&
     openssl x509 -in "$t/deny.pem" -noout -subject -fingerprint -sha256
   ```

   If it does, set Never Trust. This also distrusts every certificate that was issued under this one:

   ```shell
   sudo security add-trusted-cert -d -r deny -k /Library/Keychains/System.keychain "${t:?run the block that lists the entries first}/deny.pem"
   ```

   To set Never Trust again for a certificate that is not a system root, the name is not enough, because a process could add another certificate with the same name. Take the file from your organization, or from whoever issued the certificate, and compare the SHA-256 with the one that they give you. If you can get only the SHA-256, use the two blocks above with the SHA-1 from the list, and compare the SHA-256 before the second one. If `openssl` cannot read the file, add `-inform der` here too:

   ```shell
   cp '<certificate file>' "${t:?run the block that lists the entries first}/other.pem" &&
     openssl x509 -in "$t/other.pem" -noout -subject -fingerprint -sha256
   ```

   If it is the same, set Never Trust, also for every certificate that was issued under this one:

   ```shell
   sudo security add-trusted-cert -d -r deny -k /Library/Keychains/System.keychain "${t:?run the block that lists the entries first}/other.pem"
   ```

   Do not set Never Trust for a certificate only because you do not know it: it can be one that macOS or your apps need. A certificate that you do not set again can stay in a keychain, but these settings no longer make macOS trust it.

   At the end, run `rm -rf "$t"`. These steps reset the settings, but they cannot show whether a process used the open rule, or what else it did. If you have a reason to think that one did, erase the Mac and install macOS again.

### Change an Apple profile

The Safari, Chrome on iOS, and URLSession profiles are checked against recordings, not against what someone remembers about them. Every layer of every Apple profile has a row in `tests/fixtures/apple_provenance.toml`: the TLS ClientHello, the HTTP/2 preface, the headers over HTTP/2, the headers over HTTP/1.1, the User-Agent, QUIC, and HTTP/3. Each row says whether the layer is recorded from this client and version, from another client on the same network stack, from another version, or not recorded, and names the captures. `tests/fixtures/apple_captures.json` holds what those captures contain: the ClientHello, the HTTP/2 frames, and every request with its headers in wire order, taken from the logs of `device_capture.py`.

`tests/test_apple_captures.py` sends each profile's requests through the same capture server and compares them with the captures that its rows name. A difference fails the test unless the row lists it under `differences`, with a `why`. So a change to a profile that contradicts a recorded request fails the test, and so does a new recording that contradicts a profile. Requests that were never recorded are not checked: list them under `guesses` in the row. `other_captures` names recordings of another version that the row is compared with too, for the requests that this version was not recorded with.

To change an Apple profile:

1. Record the client first, with `device_capture.py` or `apple_capture.sh`.
2. Add the client to `CAPTURES` in `scripts/apple_reference.py`: a name, the device, the OS and client versions, the log files, and the User-Agent that picks its requests out of them. Run `python scripts/apple_reference.py --logs <directory of the logs>` to rewrite `apple_captures.json`, and name the capture in the rows of the profile. The logs stay out of the repository; the fixture keeps the SHA-256 of each log it read.
3. Change the profile until `tests/test_apple_captures.py` passes. Do not add a `differences` entry to make a test pass unless the difference is known and its `why` says where it comes from.
4. A layer that cannot be recorded can be taken from another version or another client, with status `other-version` or `same-stack` and a `note` that says from where. Do not mark it `recorded`.
5. Run `python scripts/apple_reference.py --docs` to rebuild `docs/provenance.md` from the two files, and commit it with them. `tests/test_apple_captures.py` fails when the page is out of date.

## Build wheels

A wheel contains the current native library and is tagged `py3-none-<platform>`, because the library is loaded through `ctypes` and does not link against libpython.

```shell
python setup.py bdist_wheel                 # wheel with the current library
python scripts/check_wheel.py dist/*.whl    # check the tag and the library
sh scripts/build-linux-wheel.sh x86_64      # manylinux2014 in Docker
```

`scripts/build-linux-wheel.sh` takes `x86_64` or `aarch64`, and the architecture must match the host. On Windows, `scripts/build-native.ps1 -Arch arm64` builds the library for Windows on Arm with llvm-mingw (`scripts/llvm-mingw.ps1` installs it). To smoke-test an installed wheel from outside the source tree, run `python scripts/smoke_wheel.py`.

## Release a version

The release workflow builds and publishes the wheels when you publish a GitHub Release.

1. Set the version in `pyproject.toml` and in `__version__` in `tamamo/__init__.py`. A test checks that they match. Update the version in the example output of `docs/installation.md` and `docs/diagnostics.md` too.
1. In `CHANGELOG.md`, rename `[Unreleased]` to `[VERSION] — DATE`, and add the new version to the link definitions at the end of the file. Replace `VERSION` with the release number and `DATE` with the PyPI upload date in UTC.
1. Make sure `test.yml` passes, and run `release.yml` on the branch without publishing:

   ```shell
   gh workflow run release.yml --ref BRANCH -f publish=false
   ```

   Replace `BRANCH` with the release branch.
1. Merge into `main` and tag `vVERSION`.
1. Create a GitHub Release with the `CHANGELOG.md` section as its text. Publishing the release starts the upload to PyPI.
1. In a clean environment, run `pip install tamamo==VERSION` and `python scripts/smoke_wheel.py`.

## Scripts reference

The `scripts/` directory holds these tools.

| Script | Description |
| --- | --- |
| `build-native.ps1` | Builds `tamamo/tamamo.dll` on Windows, for the machine's architecture or `-Arch amd64`/`arm64`. |
| `build-native.sh` | Builds `tamamo/tamamo.so` on Linux or `tamamo/tamamo.dylib` on macOS. Refuses to run on Windows. |
| `build-linux-wheel.sh` | Builds a manylinux2014 wheel in Docker for `x86_64` or `aarch64`. Defaults to the host architecture. |
| `llvm-mingw.ps1` | Downloads the pinned llvm-mingw release, checks its SHA-256, and puts `aarch64-w64-mingw32-clang` in `PATH`: the C compiler for Windows on Arm. |
| `check_wheel.py` | Checks that a wheel has the `py3-none-<platform>` tag and one native library of the right format. |
| `smoke_wheel.py` | Imports the installed wheel, loads the library, and sends sync and async requests to a local server. |
| `third_party.py` | `check`, `diff`, and `sync` for the patched upstream modules. |
| `upstream_tests.py` | Runs the upstream test suites of the patched modules, and `diff` rebuilds their test patches. |
| `go_consumer_check.py` | Builds a module that imports `github.com/yokai7482/tamamo/native` from a snapshot of the repository, with `CGO_ENABLED=0` for Linux, macOS, and Windows, sends a request with it, and checks that it does not depend on the upstream modules of the copies. `--worktree` takes uncommitted changes too, `--offline` the local module cache. |
| `profile_fixtures.py` | Compares the profile fingerprints with `tests/fixtures/profiles.json`. `--update` overwrites the reference. |
| `browser_update.py` | Checks for new Chrome, Firefox, Edge, Brave, and Opera releases and adds them as profiles. Windows x64 only. |
| `browser_hellos.py` | Records the ClientHello and the first request of stock Chrome and Firefox builds and builds `native/chrome_hellos.json` and `native/firefox_hellos.json`. Windows x64 only. |
| `h3_browsers.py` | Downloads browser builds and records their HTTP/3 handshake. Windows x64 only. |
| `h3_capture.py` | Recording server for the QUIC and HTTP/3 handshake. Needs aioquic. |
| `h3_profiles.py` | Builds `native/h3profiles.json` and `HTTP3_FINGERPRINTS` from captures. |
| `device_capture.py` | Capture server for a phone in the local network: TLS, HTTP/2, HTTP/3, and headers. Needs aioquic, h2, hpack, and cryptography. |
| `apple_capture.sh` | Records Safari and URLSession in the iOS Simulator and on macOS with `device_capture.py`. macOS only. Changes `/etc/hosts` and the trust settings for the run and undoes the changes on exit. |
| `android_capture.sh` | Records Chrome, okhttp, and HttpURLConnection in the Android Emulator with `device_capture.py`. Needs `adb` and `timeout` (`gtimeout` on macOS), and a JDK 17 and the Android SDK to build OkCapture. Undoes its changes to the emulator on exit. |
| `android/build_okcap.sh` | Builds `OkCapture.java` with okhttp 4.12.0 into the dex archive `okcap.jar` that `android_capture.sh` runs with `app_process`. Checks the SHA-256 of the jars that it downloads from Maven Central. |
| `apple_reference.py` | Takes the requests of each recorded Apple client out of `device_capture.py` logs into `tests/fixtures/apple_captures.json` (`--logs DIR`), and builds `docs/provenance.md` from it and `tests/fixtures/apple_provenance.toml` (`--docs`). |

## Environment variables

These environment variables affect the build and the tests.

| Variable | Default | Description |
| --- | --- | --- |
| `TAMAMO_LIBRARY` | None (the library in the package) | Path to the native library to load. |
| `TAMAMO_MAC_ARCHS` | `arm64 amd64` | Architectures that `build-native.sh` builds on macOS. |
| `MACOSX_DEPLOYMENT_TARGET` | `12.0` | Minimum macOS version of the library. |
| `CC` | `gcc` (`aarch64-w64-mingw32-clang` for arm64) | C compiler that `build-native.ps1` uses. |
| `GO_VERSION` | `1.26.12` | Go version that `build-linux-wheel.sh` installs in the Docker image. |
| `TAMAMO_BROWSER_CACHE` | `browsers` | Download cache of `h3_browsers.py`, `browser_hellos.py`, and `browser_update.py`. `h3_capture.py` reads it to find the browsers downloaded there. |

## CI workflows

Six GitHub Actions workflows run the checks, the release, the Apple and Android captures, and the profile updates.

| Workflow | Trigger | Jobs |
| --- | --- | --- |
| `.github/workflows/test.yml` | Every push and pull request, and a manual run | `third_party.py check`, the native build, Go tests, and pytest on Windows x64 and Arm, Linux, and Intel macOS, and on the free-threaded Python 3.14t (Linux and Windows) with the GIL off. Where aioquic does not install, the HTTP/3 tests are skipped. `upstream_tests.py` on Windows and Linux. On Linux, the Go package built with `CGO_ENABLED=0` for Linux, macOS, and Windows, and `go_consumer_check.py`. |
| `.github/workflows/govulncheck.yml` | Every push and pull request, and every Monday | `govulncheck` on the native library. It fails when the code calls a function with a known vulnerability in a Go module or in the standard library of the Go version that CI uses. It does not check the upstream projects of the copies in `native/third_party`. |
| `.github/workflows/release.yml` | A published GitHub Release, or a manual run with the `publish` input | Builds 5 wheels (Windows x64 and arm64, manylinux2014 x86_64 and aarch64, macOS universal2) and runs `check_wheel.py`. Smoke-tests each wheel on 5 runners with Python 3.11 to 3.15 and the free-threaded 3.14t, and in the manylinux2014 (glibc 2.17) image, then publishes to PyPI through Trusted Publishing. A separate job smoke-tests the macOS wheel on Apple silicon; publishing does not wait for it. |
| `.github/workflows/apple-capture.yml` | A push to a `capture/**` branch, or a manual run with the `runtimes`, `os`, and `args` inputs | Runs `apple_capture.sh` on macOS runner images, by default `macos-15-intel`, `macos-15`, and `macos-26`, and uploads the captures as artifacts. For more information, see [Capture an iPhone](#capture-an-iphone). |
| `.github/workflows/android-capture.yml` | A push to a `capture-android/**` branch, or a manual run with the `api_levels` and `args` inputs | Checks that `api_levels` is a non-empty JSON list of whole numbers from 21 to 99, by default `[24, 26, 28, 29, 30, 31, 32, 33, 34, 35, 36]`, and stops otherwise. Then runs `android_capture.sh` in the Android Emulator with the `google_apis` x86_64 image of each API level on `ubuntu-latest`, and uploads the captures as `captures-android-<api>` artifacts. For more information, see [Capture an iPhone](#capture-an-iphone). |
| `.github/workflows/freshness.yml` | Every Monday, or a manual run with the `chrome`, `firefox`, `edge`, `brave`, and `opera` inputs | Runs `browser_update.py check` and, for a newer Chrome, Firefox, Edge, Brave, or Opera release, `browser_update.py update` on `windows-latest`, with the runner's Edge. Pushes the result to a `freshness/*` branch and opens a pull request, a draft if the tests fail or a step needs a hand edit. Uploads the captures as an artifact and opens an issue when nothing could be added. While a `freshness/*` pull request is open, the workflow waits for it. With the default `GITHUB_TOKEN`, enable **Allow GitHub Actions to create and approve pull requests** in the repository settings; the workflow then starts `test.yml` on the branch itself. With a `FRESHNESS_TOKEN` secret, a token that may push and open pull requests, the push starts the tests as usual. |

## Further reading

* [Contributing to tamamo](../CONTRIBUTING.md)
* [Installing tamamo](installation.md)
* [Known limitations](limitations.md)
