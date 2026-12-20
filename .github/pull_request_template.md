## What this pull request changes

<!-- Describe the change and why it is needed. If it fixes an issue, add "Fixes #ISSUE-NUMBER". -->

## How it was tested

<!-- Describe the tests you added or ran. For fingerprint changes, say how you captured the real client. -->

## Checklist

<!-- For more information, see CONTRIBUTING.md. -->

- [ ] A test fails without this change and passes with it
- [ ] `python -m pytest -q` passes
- [ ] `go test ./...` in the repository root passes
- [ ] `python scripts/third_party.py check` and `python scripts/upstream_tests.py` pass, if `native/third_party/` changed
- [ ] The documentation describes the new behavior
- [ ] `CHANGELOG.md` describes user-visible changes under `[Unreleased]`
