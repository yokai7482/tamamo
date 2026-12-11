"""Shared pytest options and fixtures."""
import os

import pytest


@pytest.fixture(autouse=True)
def _no_proxy_environment(monkeypatch):
    """Sessions read proxy variables (trust_env=True): a developer's HTTPS_PROXY must
    not route the local test servers' traffic."""
    for name in list(os.environ):
        if name.lower().endswith("_proxy") or name == "REQUEST_METHOD":
            monkeypatch.delenv(name, raising=False)


def pytest_addoption(parser):
    parser.addoption("--run-online", action="store_true", default=False, help="run tests that hit httpbin.org")
