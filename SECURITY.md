# Security policy

This policy explains which versions of tamamo receive security fixes and how to report a vulnerability privately.

## Supported versions

Security fixes go into the next release. Older versions are not patched, so use the latest version from [PyPI](https://pypi.org/project/tamamo/).

| Version | Supported |
|---|---|
| 0.6.x | Yes |
| Earlier versions | No |

## Report a vulnerability

> [!WARNING]
> Do not report security vulnerabilities through public issues, discussions, or pull requests.

Report vulnerabilities through GitHub's private vulnerability reporting. Only you and the maintainers can see the report.

1. Open the [private vulnerability reporting form](https://github.com/yokai7482/tamamo/security/advisories/new). You can also reach it from the **Security** tab of the repository by clicking **Report a vulnerability**.
1. Describe the vulnerability. Include this information:

   * The tamamo version
   * The operating system
   * The steps or the code that reproduce the problem
   * What an attacker gains by exploiting it

1. Submit the report. You can follow the discussion of the report and its fix in the advisory.

If you can't use the form, send a direct message to [@kitsunebi4403:matrix.org](https://matrix.to/#/@kitsunebi4403:matrix.org) on Matrix. Direct messages in Matrix clients such as Element are end-to-end encrypted by default.

## What counts as a vulnerability

Report any problem that weakens the security of the connections tamamo makes or leaks data that tamamo should protect. For example:

* A TLS certificate is not checked although `verify` is on.
* Credentials or cookies are sent to a host they do not belong to, for example after a redirect or through a proxy.
* Secrets are left in the output of `r.trace()`, or in the output of `export_profile()` without `include_secrets=True`.
* A server or proxy can crash the native library or corrupt its memory with what it sends.

A site that detects tamamo is not a vulnerability. To report it, open an issue with the **Fingerprint mismatch** form instead.

## Vulnerabilities in upstream modules

The native library is built from patched copies of the `fhttp`, [`tls-client`](https://github.com/bogdanfinn/tls-client), `utls`, `quic-go-utls`, and `qpack` modules. If a vulnerability also exists in one of these modules, report it to that project as well. For the list of modules, see [Third-party notices](THIRD_PARTY_NOTICES.md).
