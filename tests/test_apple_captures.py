"""Each Apple profile against the recordings of the real clients, layer by layer.

tests/fixtures/apple_provenance.toml says where each layer of each Apple profile comes
from and which recordings (tests/fixtures/apple_captures.json, scripts/apple_reference.py)
it must match. Here each profile goes to the servers that recorded the clients
(scripts/device_capture.py) and what arrives is compared with those recordings: the
ClientHello, the HTTP/2 preface, the User-Agent, and every recorded request over HTTP/2,
HTTP/1.1 and HTTP/3, replayed with what its page passed (names, values and order of the rest
come from the profile) and again with every recorded header passed (order). A
difference fails unless the table lists it, with why; so does a listed one that no
longer occurs. docs/provenance.md is rendered from the table.
"""
from __future__ import annotations

import fnmatch
import json
import sys
import tempfile
from pathlib import Path

import pytest

pytest.importorskip("h2")  # the HTTP/2 server of device_capture.py
pytest.importorskip("aioquic")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import apple_reference as ar  # noqa: E402

import tamamo  # noqa: E402

PROV = ar.load_provenance()["profiles"]
REF = json.loads(ar.FIXTURE.read_text(encoding="utf-8"))
H3 = ar.load_h3()
STATUSES = {"recorded", "same-stack", "other-version", "unrecorded", "not-sent"}
COMPARED = {"recorded", "same-stack", "other-version"}
WIRE_LAYERS = ("tls", "http2", "headers", "http1", "user_agent", "http3")
CASES = [(name, layer) for name, p in PROV.items() for layer in WIRE_LAYERS if p[layer]["status"] in COMPARED]


def _apple(identifier: str) -> bool:
    return identifier.startswith(("safari_", "chrome_ios_", "cfnetwork_")) or "_ios" in identifier


@pytest.fixture(scope="module")
def comparison():
    with tempfile.TemporaryDirectory() as directory:
        wire = ar.Wire(directory)
        try:
            yield ar.Comparison(wire, REF["captures"])
        finally:
            wire.close()


def _differences(c: ar.Comparison, name: str, layer: str, cid: str) -> list[str]:
    if layer == "tls":
        return c.tls(name, cid)
    if layer == "http2":
        return c.http2(name, cid)
    if layer == "user_agent":
        return c.user_agent(name, cid)
    return c.headers(name, cid, {"headers": "h2", "http1": "http/1.1", "http3": "h3"}[layer])


@pytest.mark.parametrize("name,layer", CASES, ids=[f"{n}-{x}" for n, x in CASES])
def test_matches_recordings(comparison, name, layer):
    entry = PROV[name][layer]
    found = [d for cid in [*entry["captures"], *entry.get("other_captures", [])]
             for d in _differences(comparison, name, layer, cid)]
    known = [k["match"] for k in entry.get("differences", [])]
    unexplained = [d for d in found if not any(fnmatch.fnmatchcase(d, k) for k in known)]
    stale = [k for k in known if not any(fnmatch.fnmatchcase(d, k) for d in found)]
    assert not unexplained, f"{name} {layer} differs from the recordings:\n  " + "\n  ".join(unexplained)
    assert not stale, f"{name} {layer}: listed differences that no longer occur: {stale}"


@pytest.mark.parametrize("name", [n for n, p in PROV.items() if p["http2"]["status"] == "not-sent"])
def test_no_http2(comparison, name):
    assert not comparison.offers_h2(name)


def test_table_covers_every_apple_profile():
    apple = {i for i in tamamo.ALL_IDENTIFIERS if _apple(i)}
    assert apple == set(PROV), (sorted(apple - set(PROV)), sorted(set(PROV) - apple))


def test_table_is_well_formed():
    for name, p in PROV.items():
        assert p["family"] in ("ios", "macos", "apps"), name
        for layer in (*WIRE_LAYERS, "quic"):
            e = p[layer]
            assert e["status"] in STATUSES, (name, layer)
            assert set(e) <= {"status", "captures", "other_captures", "guesses", "differences", "note",
                              "h3_capture"}, (name, layer)
            if layer in WIRE_LAYERS:
                assert bool(e.get("captures")) == (e["status"] in COMPARED), (name, layer)
                named = [*e.get("captures", []), *e.get("other_captures", [])]
                assert all(c in REF["captures"] for c in named), (name, layer)
            else:
                assert "other_captures" not in e, (name, layer)
            assert all(isinstance(g, str) and g for g in e.get("guesses", [])), (name, layer)
            for d in e.get("differences", []):
                assert set(d) == {"match", "why"} and d["why"], (name, layer, d)


@pytest.mark.parametrize("name", list(PROV))
def test_http3_source(name):
    """QUIC and HTTP/3 name the capture native/h3profiles.json gives the profile."""
    sent = H3["profiles"].get(name)
    for layer in ("quic", "http3"):
        e = PROV[name][layer]
        if sent is None:
            assert e["status"] == "not-sent", (name, layer)
        else:
            assert e["status"] in COMPARED and e.get("h3_capture") == sent["capture"], (name, layer, sent)


def test_recordings_are_the_extractors():
    """apple_captures.json holds the captures apple_reference.py extracts."""
    assert list(REF["captures"]) == list(ar.CAPTURES)
    for cid, c in REF["captures"].items():
        assert c["logs"] == ar.CAPTURES[cid]["logs"]
        assert all(log in REF["logs"] for log in c["logs"])


def test_docs_are_rendered_from_the_table():
    rendered = ar.render_doc(ar.load_provenance(), REF, H3)
    assert ar.DOC.read_text(encoding="utf-8") == rendered, "run: python scripts/apple_reference.py --docs"
