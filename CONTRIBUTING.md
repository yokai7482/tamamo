# Contributing to tamamo

You can contribute to tamamo by reporting bugs, sharing fingerprint captures from real browsers and apps, suggesting features, and opening pull requests. This guide explains what to include in a report and how to prepare a change.

Everyone who takes part in the project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md).

> [!WARNING]
> Do not report security vulnerabilities in public issues. Report them privately as described in the [Security policy](SECURITY.md).

## Ways to contribute

* Ask a question or discuss an idea: Start a discussion in [GitHub Discussions](https://github.com/yokai7482/tamamo/discussions).
* Report a bug: Open an issue with the **Bug report** form.
* Report a fingerprint mismatch: If a profile does not look like the browser or app it is named after, open an issue with the **Fingerprint mismatch** form.
* Suggest a feature: Open an issue with the **Feature request** form and describe the problem you want to solve, not only the solution.
* Improve the documentation or examples: Fix mistakes, fill gaps, or add an example to `examples/`.
* Submit a pull request: Fix a bug or implement a change discussed in an issue.

Write issues, pull requests, code comments, and documentation in English.

## Report a bug

Open an issue with the **Bug report** form. The form asks for this information:

* The tamamo version (`tamamo.__version__`), the Python version, and the operating system.
* The profile (`client_identifier`) and the other session options.
* The smallest code that shows the problem, and what you expected to happen instead.
* For an exception, its type and its `kind`, `stage`, and `retryable` attributes. For more information, see [Timeouts, retries, and errors](docs/timeouts-and-errors.md).
* For a wrong request or response, the output of `r.trace()`.

`r.trace()` hides query values, cookies, credentials, and token-like headers, and keeps only the length and SHA-256 hash of the request and response bodies. Read the output before you post it. For more information, see [Diagnostics and fingerprint checks](docs/diagnostics.md).

## Report a fingerprint mismatch

A fingerprint mismatch report is most useful when it shows what differs and how you know it. Open an issue with the **Fingerprint mismatch** form and include:

* The same page fetched by the real client and by tamamo. For example, open `https://tls.peet.ws/api/all` in the browser, and compare the JSON it shows with `r.fingerprint` from tamamo for the same URL.
* The browser or app version, its operating system, and the network you used, such as a proxy or VPN. Some fingerprint fields depend on them.

The Safari profiles for macOS, iOS, and iPadOS and the mobile app profiles are not captured from real devices, so captures from those devices help the most. For more information, see [Known limitations](docs/limitations.md). To record an HTTP/3 handshake, use `scripts/h3_capture.py`.

## Set up a development environment

To build the native library and run the tests, you need:

* Python 3.11 or later.
* Go 1.26 or later.
* A C compiler. On Windows, use MinGW-w64 and make sure `gcc` is in your `PATH`.

1. Build the native library from the repository root.

   On Windows, in PowerShell:

   ```powershell
   ./scripts/build-native.ps1
   ```

   On Linux or macOS:

   ```shell
   sh ./scripts/build-native.sh
   ```

1. Install tamamo in editable mode with the test dependencies.

   ```shell
   pip install -e ".[test]"
   ```

1. Run the Python tests. The tests start their own local servers and do not need internet access.

   ```shell
   python -m pytest -q
   ```

1. Run the Go tests and check the upstream modules.

   ```shell
   go test ./...
   python scripts/third_party.py check
   ```

For the project layout, checking that a test catches a bug, changing the upstream modules, recording browser fingerprints, and the release process, see [Developing tamamo](docs/development.md).

## Make a pull request

Keep each pull request focused on one change, and explain what it changes and why. Before you open it, make sure that:

* A fix comes with a test that fails without the fix. Tests run against local servers and must not need internet access.
* `python -m pytest -q` and `go test ./...` in the repository root pass.
* If you changed the patched upstream modules in `native/third_party/`, each change has a `// tamamo: REASON` comment, the patch is updated with `python scripts/third_party.py diff`, and `python scripts/third_party.py check` and `python scripts/upstream_tests.py` pass.
* The documentation describes the new behavior.
* `CHANGELOG.md` describes user-visible changes under `[Unreleased]`.

## Style

### Code

Do not reformat code you do not change. Some Go files are not formatted with gofmt, and a whole-file reformat hides the real change in the diff.

### Documentation

The documentation follows the [GitHub Docs style guide](https://docs.github.com/en/contributing/style-guide-and-content-model/style-guide) and is written in English only.

The documentation follows the code. Check defaults, exception types, error messages, and behavior on the wire against the code or a test before you document them. The test suite also checks the documentation:

* Every script in `examples/` runs from start to finish.
* Every Python code block in the Markdown files compiles.
* Every relative link points to an existing file and heading.

## License

By contributing, you agree that your contribution is licensed under the [MIT license](LICENSE).

## Further reading

* [Examples](examples/README.md)
