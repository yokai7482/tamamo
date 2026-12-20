"""tamamo.adapters.scrapy: real Scrapy crawls (in a subprocess, since a Twisted reactor can be
installed once per process) against the loopback httpbin stand-in."""
from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("scrapy")

import tamamo
from httpbin_local import HTTPBin

ROOT = Path(__file__).resolve().parent.parent
PROFILE = "firefox_148"

CRAWL = r'''
import json, sys
from scrapy import FormRequest, Request, Spider
from scrapy.crawler import CrawlerProcess

mode, base, deadPort, profile, out = sys.argv[1:6]
results = {}

def failed(key):
    def errback(failure):
        results[key] = {"error": type(failure.value).__name__, "module": type(failure.value).__module__,
                        "message": str(failure.value)}
    return errback

class Probe(Spider):
    name = "probe"

    async def start(self):  # Scrapy >= 2.13; older versions call start_requests()
        for request in self.start_requests():
            yield request

    def start_requests(self):
        if mode == "reactor":
            yield Request(f"{base}/get", errback=failed("reactor"))
            return
        yield Request(f"{base}/headers", cb_kwargs={"key": "default"})
        yield Request(f"{base}/headers", headers={"Accept-Language": "de-DE", "X-Spider": "1", "Sec-Fetch-User": None},
                      cb_kwargs={"key": "explicit"}, dont_filter=True)
        yield Request(f"{base}/cookies/set?flavour=tamamo", callback=self.cookies)
        # httpbin_local answers an absolute-form proxy request too: it stands in for the proxy
        proxy = base.replace("http://", "http://us%20er:p%40ss@")
        yield Request("http://proxied.test/headers", meta={"proxy": proxy}, cb_kwargs={"key": "proxied"})
        yield Request(f"{base}/redirect/2", callback=self.redirect)
        yield Request(f"{base}/gzip", callback=self.gzip)
        yield FormRequest(f"{base}/post", formdata={"a": "1"}, callback=self.post)
        yield Request(f"{base}/delay/3", meta={"download_timeout": 0.5}, errback=failed("timeout"))
        yield Request(f"http://127.0.0.1:{deadPort}/", errback=failed("refused"))
        yield Request(f"{base}/bytes/5000", meta={"download_maxsize": 1000}, errback=failed("maxsize"))
        yield Request(f"{base}/headers?latin", headers={"X-Text": b"caf\xe9"}, errback=failed("latin"))
        yield Request(f"http://proxied.test/headers?bad", meta={"proxy": base},
                      headers={"Proxy-Authorization": b"Basic !!!notb64"}, errback=failed("badauth"))

    def parse(self, response, key):
        results[key] = {"headers": response.json()["headers"], "protocol": response.protocol,
                        "ip": str(response.ip_address)}

    def cookies(self, response):
        results["cookies"] = {"url": response.url, "seen": response.json()["cookies"],
                              "redirects": response.meta.get("redirect_urls")}
        # without Scrapy's Cookie header nothing is left: tamamo kept no jar of its own
        yield Request(f"{base}/cookies", meta={"dont_merge_cookies": True}, dont_filter=True, callback=self.noJar)

    def noJar(self, response):
        results["nojar"] = response.json()["cookies"]

    def redirect(self, response):
        results["redirect"] = {"url": response.url, "redirects": response.meta.get("redirect_urls")}

    def gzip(self, response):
        results["gzip"] = {"body": response.json(), "encoding": response.headers.getlist("Content-Encoding"),
                           "length": response.headers.get("Content-Length").decode(), "size": len(response.body)}

    def post(self, response):
        results["post"] = response.json()["form"]

handler = "tamamo.adapters.scrapy.TamamoDownloadHandler"
reactor = "twisted.internet.selectreactor.SelectReactor" if mode == "reactor" else \
    "twisted.internet.asyncioreactor.AsyncioSelectorReactor"
process = CrawlerProcess(settings={
    "TWISTED_REACTOR": reactor, "DOWNLOAD_HANDLERS": {"http": handler, "https": handler},
    "TAMAMO_PROFILE": profile, "RETRY_TIMES": 1, "LOG_LEVEL": "ERROR", "TELNETCONSOLE_ENABLED": False,
    "REMOTE_CONTROL_ENABLED": False,
})
crawler = process.create_crawler(Probe)
process.crawl(crawler)
process.start()
results["stats"] = crawler.stats.get_stats()
with open(out, "w") as f: json.dump(results, f, default=str)
'''


def _crawl(tmp_path: Path, mode: str) -> dict:
    script, out = tmp_path / "crawl.py", tmp_path / "out.json"
    script.write_text(CRAWL)
    with socket.socket() as probe:  # a port that nothing listens on
        probe.bind(("127.0.0.1", 0))
        deadPort = probe.getsockname()[1]
    server = HTTPBin()
    try:
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [str(ROOT), os.environ.get("PYTHONPATH")]))}
        run = subprocess.run([sys.executable, str(script), mode, server.url, str(deadPort), PROFILE, str(out)],
                             cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    finally:
        server.close()
    assert run.returncode == 0, run.stderr[-3000:]
    return json.loads(out.read_text())


def _lower(headers: dict) -> dict:
    return {k.lower(): v for k, v in headers.items()}


@pytest.fixture(scope="module")
def crawl(tmp_path_factory) -> dict:
    return _crawl(tmp_path_factory.mktemp("scrapy"), "crawl")


@pytest.fixture(scope="module")
def profileHeaders() -> dict:
    with tamamo.Session(client_identifier=PROFILE) as s:
        return _lower(dict(s.headers))


def test_profile_headers_replace_scrapy_defaults(crawl, profileHeaders):
    sent = _lower(crawl["default"]["headers"])
    assert sent["user-agent"] == profileHeaders["user-agent"]
    assert "Scrapy" not in sent["user-agent"]
    assert sent["accept-language"] == profileHeaders["accept-language"] != "en"
    assert sent["accept"] == profileHeaders["accept"]
    assert crawl["default"]["protocol"] == "HTTP/1.1"
    assert crawl["default"]["ip"] == "127.0.0.1"


def test_explicit_spider_headers_are_kept(crawl):
    sent = _lower(crawl["explicit"]["headers"])
    assert sent["accept-language"] == "de-DE"
    assert sent["x-spider"] == "1"
    assert "sec-fetch-user" not in sent  # None: not even the profile's header goes out


def test_cookies_and_redirects_belong_to_scrapy(crawl):
    assert crawl["cookies"]["seen"] == {"flavour": "tamamo"}
    assert crawl["cookies"]["url"].endswith("/cookies")
    assert crawl["cookies"]["redirects"][0].endswith("/cookies/set?flavour=tamamo")
    assert crawl["nojar"] == {}
    assert crawl["redirect"]["url"].endswith("/get")
    assert len(crawl["redirect"]["redirects"]) == 2


def test_proxy_meta_and_its_credentials(crawl):
    sent = _lower(crawl["proxied"]["headers"])
    assert sent["host"] == "proxied.test"
    # HttpProxyMiddleware moved the URL's credentials into Proxy-Authorization; the handler
    # put them back into the proxy URL, and tamamo authenticated with them
    assert sent["proxy-authorization"] == "Basic " + base64.b64encode(b"us er:p@ss").decode()


def test_gzip_body_is_decoded_once(crawl, profileHeaders):
    gz = crawl["gzip"]
    assert gz["body"]["gzipped"] is True
    assert gz["encoding"] == []
    assert int(gz["length"]) == gz["size"]
    # the profile's Accept-Encoding, not HttpCompressionMiddleware's
    assert _lower(gz["body"]["headers"])["accept-encoding"] == profileHeaders["accept-encoding"]


def test_post_body(crawl):
    assert crawl["post"] == {"a": "1"}


def test_errors_reach_retry_middleware(crawl):
    stats = crawl["stats"]
    assert crawl["timeout"]["error"] in ("DownloadTimeoutError", "TimeoutError")
    assert "took longer than 0.5 seconds" in crawl["timeout"]["message"]
    assert crawl["refused"]["error"] in ("DownloadConnectionRefusedError", "ConnectionRefusedError")
    # each of the two was retried once (RETRY_TIMES=1), then given up
    assert stats["retry/count"] == 2
    assert stats["retry/max_reached"] == 2
    # a body over download_maxsize is cancelled, as in Scrapy, and not retried
    assert crawl["maxsize"]["error"] in ("DownloadCancelledError", "CancelledError")


def test_what_cannot_be_sent_fails_clearly(crawl):
    assert crawl["latin"]["error"] == "ValueError" and "not UTF-8" in crawl["latin"]["message"]
    assert crawl["badauth"]["error"] == "ValueError" and "Proxy-Authorization" in crawl["badauth"]["message"]


def test_non_asyncio_reactor_is_refused(tmp_path):
    result = _crawl(tmp_path, "reactor")["reactor"]
    assert result["error"] == "NotSupported"
    assert "AsyncioSelectorReactor" in result["message"]
