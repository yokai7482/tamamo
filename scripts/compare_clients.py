"""Compare what Python HTTP clients that impersonate Chrome send with what the real
Chrome they claim to be sends, on loopback, and write docs/comparison.md.

  python scripts/compare_clients.py run [--out DIR] [--cache DIR] [--repeat N] [--timeout S] [--reuse-chrome]
  python scripts/compare_clients.py docs [RESULTS] [--write]

run finds the newest Chrome desktop target of each impersonating library (curl_cffi,
primp, rnet, tls_client) and uses tamamo's newest captured Chrome profile; tamamo is
also run with its profile of a competitor's milestone, if it has one. It downloads the
Chrome for Testing build of every milestone involved (h3_browsers.chrome_build) and
records each build --repeat times with browser_hellos.capture_chrome, once against a
server that selects h2 and once against one that selects http/1.1. Then every client
sends GET https://localhost:PORT/ with its defaults for the target, three times with a
new session each time, to the same kind of server (browser_hellos.Server); each client
runs in a subprocess of its own with a timeout. requests, httpx and aiohttp run too,
as baselines without impersonation, and are compared with the newest Chrome. The only
argument added to a library's defaults is primp's impersonate_os="windows" (primp
picks a random OS per client otherwise, see fetch_args).

Everything goes to DIR/results.json (the raw ClientHello records and the first
request of every connection); DIR defaults to tamamo-compare in the system's temporary
directory and the Chrome builds to TAMAMO_BROWSER_CACHE or tamamo-browsers there, so
nothing is written into the checkout. --reuse-chrome keeps the complete Chrome
captures already in DIR and captures the missing or failed ones again.

docs compares the results field by field and prints the page; RESULTS is a results
directory, a results.json or a .json.gz, by default the trimmed results the page was
made from (RESULTS_FILE). docs --write writes docs/comparison.md, the summary table
in README.md (between its markers) and, from new results, RESULTS_FILE: the same results with the bytes that are random on every
connection (random, session ID, key shares, GREASE ECH payload) zeroed, gzipped.

Run it with a Python that has the clients installed plus cryptography and hpack;
tamamo comes from this checkout. Measured traffic stays on 127.0.0.1.
"""
from __future__ import annotations

import argparse
import copy
import datetime
import gzip
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# tamamo from this checkout first, then browser_hellos and h3_browsers, then test_wire
sys.path[:0] = [str(ROOT), str(ROOT / "scripts"), str(ROOT / "tests")]

DOC = ROOT / "docs" / "comparison.md"
# the trimmed results docs/comparison.md is made from (docs --write writes both)
RESULTS_FILE = ROOT / "tests" / "fixtures" / "compare_results.json.gz"
CONNECTIONS = 3
ALPNS = ("h2", "http/1.1")

# ---------------------------------------------------------------------------
# names for the diffs
# ---------------------------------------------------------------------------

EXTENSIONS = {
    0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats",
    13: "signature_algorithms", 16: "alpn", 17: "status_request_v2", 18: "signed_certificate_timestamp",
    21: "padding", 22: "encrypt_then_mac", 23: "extended_master_secret", 27: "compress_certificate",
    28: "record_size_limit", 34: "delegated_credentials", 35: "session_ticket", 41: "pre_shared_key",
    43: "supported_versions", 45: "psk_key_exchange_modes", 49: "post_handshake_auth",
    50: "signature_algorithms_cert", 51: "key_share", 17513: "application_settings_old",
    17613: "application_settings", 30032: "channel_id", 51764: "trust_anchors", 65037: "encrypted_client_hello",
    65281: "renegotiation_info",
}
GROUPS = {
    23: "P-256", 24: "P-384", 25: "P-521", 29: "X25519", 30: "X448", 256: "ffdhe2048", 257: "ffdhe3072",
    258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192", 4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768",
    25497: "X25519Kyber768Draft00",
}
CERT_COMPRESSION = {1: "zlib", 2: "brotli", 3: "zstd"}


def grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def _u16s(b: bytes) -> list[int]:
    return [int.from_bytes(b[i:i + 2], "big") for i in range(0, len(b) - 1, 2)]


def _ext(v: int) -> str:
    return f"{EXTENSIONS[v]} ({v})" if v in EXTENSIONS else str(v)


def _group(v: int) -> str:
    return f"{GROUPS[v]} ({v})" if v in GROUPS else str(v)


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------

def tls_features(record: bytes) -> dict:
    """The fields of a ClientHello that the comparison looks at, GREASE removed."""
    from test_wire import parse_hello
    h = parse_hello(record)
    e = h["exts"]
    order = [t for t in h["order"] if not grease(t)]
    legacy, ciphers, _, groups, points = h["ja3"].split(",")
    alps = [c for c in (17513, 17613) if c in e]
    return {
        "ja4": h["ja4"],
        "ja3": h["ja3"],
        # JA3 with the extensions sorted: the same for every connection of a client
        # that shuffles its extensions, as Chrome does
        "ja3_sorted": ",".join([legacy, ciphers, "-".join(str(t) for t in sorted(order)), groups, points]),
        "order": order,
        "extensions": sorted(order),
        "ciphers": [c for c in h["ciphers"] if not grease(c)],
        "groups": [g for g in h["groups"] if not grease(g)],
        "sig_algs": [s for s in h["sig"] if not grease(s)],
        "alpn": h["alpn_list"],
        "alps": alps,
        "ech_grease": 65037 in e,
        "compress_certificate": [c for c in _u16s(e[27][1:])] if 27 in e else [],
        "key_share": [g for g, _ in h["key_share"] if not grease(g)],
        "record_size_limit": int.from_bytes(e[28][:2], "big") if 28 in e else None,
        "session_ticket": 35 in e,
        "padding": 21 in e,
        "grease": any(grease(v) for v in h["ciphers"] + h["order"] + h["groups"]),
        "versions": [f"{v:#06x}" for v in h["versions"] if not grease(v)],
    }


def _seq_diff(got: list, want: list, name=str) -> str:
    if got == want:
        return ""
    missing = [name(v) for v in want if v not in got]
    extra = [name(v) for v in got if v not in want]
    parts = []
    if missing:
        parts.append("missing " + ", ".join(missing))
    if extra:
        parts.append("extra " + ", ".join(extra))
    # the values both have, in the order of each
    if [v for v in got if v in want] != [v for v in want if v in got]:
        parts.append("different order" if parts else "same values, different order")
    return "; ".join(parts) or "differs"


def _flag(v: bool) -> str:
    return "sent" if v else "not sent"


TLS_FIELDS: list[tuple[str, str]] = [
    ("ja4", "JA4"),
    ("ja3_sorted", "JA3 (GREASE removed, extensions sorted)"),
    ("extensions", "Extension set"),
    ("ciphers", "Cipher suites"),
    ("groups", "Supported groups"),
    ("sig_algs", "Signature algorithms"),
    ("alpn", "ALPN"),
    ("alps", "ALPS"),
    ("ech_grease", "GREASE ECH"),
    ("compress_certificate", "Certificate compression"),
    ("key_share", "Key shares"),
    ("record_size_limit", "Record size limit"),
    ("session_ticket", "Session ticket"),
    ("padding", "Padding"),
    ("grease", "GREASE"),
    ("versions", "Supported versions"),
]


def describe_tls_diff(field: str, got, want) -> str:
    """A short description of how got differs from want ("" if equal)."""
    if got == want:
        return ""
    if field == "ja4":
        return f"{got}, Chrome {want}"
    if field == "ja3_sorted":
        g, w = got.split(","), want.split(",")
        labels = ["version", "ciphers", "extensions", "groups", "point formats"]
        return "; ".join(f"{labels[i]} differ" for i in range(5) if g[i] != w[i]) or "differs"
    if field == "extensions":
        return _seq_diff(got, want, _ext)
    if field in ("groups", "key_share"):
        return _seq_diff(got, want, _group)
    if field in ("ciphers", "sig_algs"):
        return _seq_diff(got, want, lambda v: f"{v:#06x}")
    if field == "alpn":
        return f"{','.join(got) or 'none'}, Chrome {','.join(want) or 'none'}"
    if field == "alps":
        def alps(v: list) -> str:
            return " and ".join(f"{c}" for c in v) or "none"
        return f"{alps(got)}, Chrome {alps(want)}"
    if field == "compress_certificate":
        def names(v: list) -> str:
            return ",".join(CERT_COMPRESSION.get(c, str(c)) for c in v) or "none"
        return f"{names(got)}, Chrome {names(want)}"
    if isinstance(got, bool):
        return f"{_flag(got)}, Chrome {_flag(want)}"
    if field == "record_size_limit":
        return f"{got if got is not None else 'not sent'}, Chrome {want if want is not None else 'not sent'}"
    return f"{got}, Chrome {want}"


def compare_field(field: str, got, wants: list) -> dict:
    """match if got equals the value of any reference capture (Chrome may vary)."""
    if got is None and field != "record_size_limit":
        return {"status": "n/a", "detail": ""}
    if any(got == w for w in wants):
        return {"status": "match", "detail": ""}
    return {"status": "differs", "detail": describe_tls_diff(field, got, wants[0])}


def randomizes(orders: list[list[int]]) -> bool | None:
    """Whether the extension order changed between connections (None: fewer than 2)."""
    if len(orders) < 2:
        return None
    return len({tuple(o) for o in orders}) > 1


def compare_tls(client_hellos: list[bytes], ref_hellos: list[bytes]) -> dict:
    """The fields of the client's first ClientHello against the reference, whether the
    extension order changes over all of its connections, and the fields that are not
    the same on every connection (varying: field -> its distinct values)."""
    got = [tls_features(r) for r in client_hellos]
    ref = [tls_features(r) for r in ref_hellos]
    if not got or not ref:
        return {"fields": {f: {"status": "n/a", "detail": "no ClientHello"} for f, _ in TLS_FIELDS},
                "randomized": None, "chrome_randomized": randomizes([r["order"] for r in ref]) if ref else None,
                "connections": len(got), "varying": {}, "ja4s": sorted({g["ja4"] for g in got})}
    first = got[0]
    fields = {f: compare_field(f, first[f], [r[f] for r in ref]) for f, _ in TLS_FIELDS}
    varying = {}
    for f, _ in TLS_FIELDS:
        values = []
        for g in got:
            if g[f] not in values:
                values.append(g[f])
        if len(values) > 1:
            varying[f] = values
    return {"fields": fields, "randomized": randomizes([g["order"] for g in got]),
            "chrome_randomized": randomizes([r["order"] for r in ref]), "ja4s": sorted({g["ja4"] for g in got}),
            "connections": len(got), "varying": varying,
            "features": {f: first[f] for f, _ in TLS_FIELDS},
            "client": {k: first[k] for k in ("ja4", "ja3_sorted", "alpn")}}


# ---------------------------------------------------------------------------
# HTTP/2 and headers
# ---------------------------------------------------------------------------

AKAMAI_PARTS = ["SETTINGS", "WINDOW_UPDATE", "PRIORITY frames", "Pseudo-header order"]
SETTINGS_NAMES = {1: "HEADER_TABLE_SIZE", 2: "ENABLE_PUSH", 3: "MAX_CONCURRENT_STREAMS", 4: "INITIAL_WINDOW_SIZE",
                  5: "MAX_FRAME_SIZE", 6: "MAX_HEADER_LIST_SIZE", 8: "ENABLE_CONNECT_PROTOCOL",
                  9: "NO_RFC7540_PRIORITIES"}


def compare_h2(got: dict | None, ref: list[dict], offered: list[str] | None = None) -> dict:
    """Akamai fingerprint (each part) and the HEADERS frame priority. offered: the
    ALPN list of the client's ClientHello (the server records only the selected one)."""
    if not ref:
        return {"status": "n/a", "detail": "no reference", "parts": {}}
    if got is None or "akamai" not in got:
        alpn = ",".join(offered) if offered else (got or {}).get("alpn")
        detail = f"sent HTTP/1.1 ({'ALPN ' + alpn if alpn else 'no ALPN'})" if got and "headers" in got else "no request"
        return {"status": "differs" if got else "n/a", "detail": detail, "parts": {}, "akamai": None,
                "want": ref[0].get("akamai")}
    # one reference capture for the status and the parts: the first one with the same
    # Akamai fingerprint (and HEADERS priority, if one has both), else the first
    same = [r for r in ref if r.get("akamai") == got["akamai"]]
    exact = [r for r in same if r.get("header_priority") == got.get("header_priority")]
    want = (exact or same or ref)[0]
    parts = {}
    gp, wp = got["akamai"].split("|"), want["akamai"].split("|")
    for i, name in enumerate(AKAMAI_PARTS):
        ok = gp[i] == wp[i]
        parts[name] = {"status": "match" if ok else "differs", "detail": "" if ok else f"{gp[i]}, Chrome {wp[i]}"}
    hp_ok = got.get("header_priority") == want.get("header_priority")
    parts["HEADERS priority"] = {"status": "match" if hp_ok else "differs",
                                 "detail": "" if hp_ok else f"{got.get('header_priority') or 'none'}, "
                                                            f"Chrome {want.get('header_priority') or 'none'}"}
    ok = bool(same)
    return {"status": "match" if ok else "differs",
            "detail": "" if ok else "; ".join(f"{k}: {v['detail']}" for k, v in parts.items()
                                              if v["status"] == "differs" and k != "HEADERS priority"),
            "parts": parts, "akamai": got["akamai"], "want": want["akamai"]}


_BRAND = re.compile(r'"((?:[^"\\]|\\.)*)";v="([^"]*)"')


def branded_sec_ch_ua(value: str) -> str:
    """The sec-ch-ua of branded Google Chrome for the one of an unbranded build.

    Chrome for Testing sends only the Chromium and the GREASE brand. Branded Chrome
    adds "Google Chrome" and orders the three as Chromium's brand-list shuffle does
    (components/embedder_support/user_agent_utils.cc): permutation number major % 6 of
    (0,1,2) (0,2,1) (1,0,2) (1,2,0) (2,0,1) (2,1,0) gives the positions of the GREASE,
    the Chromium and the Google Chrome brand; with two brands it is major % 2 of (0,1)
    (1,0). A value that already has a third brand is returned unchanged."""
    brands = _BRAND.findall(value)
    chromium = [b for b in brands if b[0] == "Chromium"]
    others = [b for b in brands if b[0] != "Chromium"]
    if len(brands) != 2 or len(chromium) != 1 or not chromium[0][1].isdigit():
        return value.replace('"HeadlessChrome"', '"Google Chrome"')
    major = int(chromium[0][1])
    orders = ((0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0))
    order = orders[major % 6]
    slots: list = [None] * 3
    slots[order[0]], slots[order[1]], slots[order[2]] = others[0], chromium[0], ("Google Chrome", str(major))
    return ", ".join(f'"{name}";v="{version}"' for name, version in slots)


def normalize_reference(headers: list[list[str]]) -> list[list[str]]:
    """Headed, branded Chrome's strings for a headless Chrome for Testing capture:
    HeadlessChrome/ -> Chrome/ in User-Agent and the "Google Chrome" brand added to
    sec-ch-ua (branded_sec_ch_ua). The other headers are the same."""
    out = []
    for name, value in headers:
        low = name.lower()
        if low == "user-agent":
            value = value.replace("HeadlessChrome/", "Chrome/")
        elif low == "sec-ch-ua":
            value = branded_sec_ch_ua(value)
        out.append([name, value])
    return out


# Chrome's frozen User-Agent platform token and sec-ch-ua-platform per desktop OS
PLATFORMS = {"Windows": ("Windows NT 10.0; Win64; x64", '"Windows"'),
             "macOS": ("Macintosh; Intel Mac OS X 10_15_7", '"macOS"'),
             "Linux": ("X11; Linux x86_64", '"Linux"')}


# other platforms a Chrome User-Agent can name (no substitution for them)
OTHER_PLATFORMS = (("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iOS"), ("CrOS", "ChromeOS"))


def user_agent(headers: list[list[str]]) -> str | None:
    return next((v for n, v in headers if n.lower() == "user-agent"), None)


def claimed_os(headers: list[list[str]]) -> str | None:
    """The desktop OS a User-Agent names (None: none of PLATFORMS)."""
    ua = user_agent(headers) or ""
    for name, (token, _) in PLATFORMS.items():
        if f"({token})" in ua:
            return name
    return None


def named_os(headers: list[list[str]]) -> str | None:
    """The OS a User-Agent names: a desktop one of PLATFORMS or a mobile one."""
    desktop = claimed_os(headers)
    if desktop:
        return desktop
    ua = user_agent(headers) or ""
    return next((name for token, name in OTHER_PLATFORMS if token in ua), None)


def adapt_platform(headers: list[list[str]], target_os: str) -> list[list[str]]:
    """A Windows reference with another desktop OS's platform strings (for a client
    that presents itself as Chrome on macOS or Linux)."""
    source = claimed_os(headers)
    if source is None or source == target_os or target_os not in PLATFORMS:
        return headers
    (old_token, old_platform), (new_token, new_platform) = PLATFORMS[source], PLATFORMS[target_os]
    out = []
    for name, value in headers:
        low = name.lower()
        if low == "user-agent":
            value = value.replace(f"({old_token})", f"({new_token})")
        elif low == "sec-ch-ua-platform" and value == old_platform:
            value = new_platform
        out.append([name, value])
    return out


def normalize_port(headers: list[list[str]]) -> list[list[str]]:
    """Each server has its own port: localhost:PORT in Host and :authority."""
    return [[n, re.sub(r":\d+$", ":PORT", v) if n.lower() in ("host", ":authority") else v] for n, v in headers]


def _regular(headers: list[list[str]]) -> list[list[str]]:
    return [[n, v] for n, v in headers if not n.startswith(":")]


def compare_headers(got: list[list[str]] | None, want: list[list[str]]) -> dict:
    """Header names in order (exact, case included) and the value of each header that
    both sent. A reference for Windows gets the platform strings of the desktop OS the
    client's User-Agent names (platform); a client that names no desktop OS is compared
    with the reference as it is (client_os None, named_os says what it names)."""
    if got is None:
        na = {"status": "n/a", "detail": "no request"}
        return {"order": dict(na), "values": dict(na, diffs=[], missing=[]), "got": [], "want": [],
                "platform": None, "ref_os": None, "client_os": None, "named_os": None, "user_agent": None}
    want = normalize_reference(want)
    ref_os, client_os = claimed_os(want), claimed_os(got)
    adapted = client_os if client_os and ref_os and client_os != ref_os else None
    if adapted:
        want = adapt_platform(want, adapted)
    g, w = _regular(normalize_port(got)), _regular(normalize_port(want))
    gn, wn = [n for n, _ in g], [n for n, _ in w]
    if gn == wn:
        order = {"status": "match", "detail": ""}
    else:
        g_case, w_case = {n.lower(): n for n in gn}, {n.lower(): n for n in wn}
        missing = [n for n in wn if n.lower() not in g_case]
        extra = [n for n in gn if n.lower() not in w_case]
        parts = []
        if missing:
            parts.append("missing " + ", ".join(missing))
        if extra:
            parts.append("extra " + ", ".join(extra))
        # the headers both sent: their order (case ignored) and their case, each on its own
        common_g = [n.lower() for n in gn if n.lower() in w_case]
        common_w = [n.lower() for n in wn if n.lower() in g_case]
        if common_g != common_w:
            parts.append("different order")
        if any(g_case[n] != w_case[n] for n in common_w):
            parts.append("different case")
        order = {"status": "differs", "detail": "; ".join(parts) or "differs"}
    gv = {n.lower(): v for n, v in g}
    diffs = []
    for n, v in w:
        if n.lower() in gv and gv[n.lower()] != v:
            diffs.append({"name": n.lower(), "got": gv[n.lower()], "want": v})
    missing_values = [n for n, _ in w if n.lower() not in gv]
    values = {"status": "match" if not diffs else "differs",
              "detail": ", ".join(d["name"] for d in diffs), "diffs": diffs, "missing": missing_values}
    return {"order": order, "values": values, "got": [n for n, _ in g], "want": wn, "platform": adapted,
            "ref_os": ref_os, "client_os": client_os, "named_os": named_os(got), "user_agent": user_agent(got)}


def compare_headers_refs(got: list[list[str]] | None, refs: list[list[list[str]]]) -> dict:
    """compare_headers with the reference captures of a milestone. Each aspect (order,
    values) is reported against one capture: the first the client matches on it, else
    the first capture."""
    if got is None or not refs:
        out = compare_headers(None, [])
        if got is not None:
            for k in ("order", "values"):
                out[k]["detail"] = "no reference"
        return out
    results = [compare_headers(got, r) for r in refs]
    by_order = next((r for r in results if r["order"]["status"] == "match"), results[0])
    by_values = next((r for r in results if r["values"]["status"] == "match"), results[0])
    return dict(by_order, values=by_values["values"])


# ---------------------------------------------------------------------------
# the whole comparison of one client
# ---------------------------------------------------------------------------

def _hellos(run: dict | None) -> list[bytes]:
    return [bytes.fromhex(h) for h in (run or {}).get("hellos", [])]


def _requests(run: dict | None) -> list[dict]:
    return [r for r in (run or {}).get("requests", []) if "error" not in r]


def _is_document(request: dict) -> bool:
    headers = {n.lower(): v for n, v in request.get("headers", [])}
    if "sec-fetch-dest" in headers:
        return headers["sec-fetch-dest"] == "document"
    return headers.get(":path", "/") == "/" and request.get("request_line", "GET / ").startswith("GET / ")


def capture_complete(cap: dict) -> bool:
    """A Chrome capture with a ClientHello and the request for the page."""
    return bool(cap.get("ok") and cap.get("hellos")
                and any("error" not in r and "headers" in r and _is_document(r) for r in cap.get("requests", [])))


def reference(chrome: dict, alpn: str) -> tuple[list[bytes], list[dict]]:
    """The first ClientHello (the only one that can't resume a session) and the
    request for the page (not the favicon) of each complete capture of a milestone."""
    caps = [c for c in chrome.get(alpn, []) if capture_complete(c)]
    hellos = [bytes.fromhex(c["hellos"][0]) for c in caps]
    reqs = [next(r for r in c["requests"] if "error" not in r and "headers" in r and _is_document(r)) for c in caps]
    return hellos, reqs


def header_variants(run: dict | None) -> int:
    """How many different header lists (port aside) the requests of a run have."""
    return len({json.dumps(normalize_port(r["headers"])) for r in _requests(run) if "headers" in r})


def compare_client(client: dict, chrome: dict) -> dict:
    """Compare a client's run with the captures of its Chrome milestone. TLS: the first
    connection field by field, all connections (to both servers) for the order and for
    fields that change; headers: the first request to each server."""
    ref_h2_hellos, ref_h2 = reference(chrome, "h2")
    _, ref_h1 = reference(chrome, "http/1.1")
    h2run, h1run = client.get("runs", {}).get("h2"), client.get("runs", {}).get("http/1.1")
    out: dict = {"tls": compare_tls(_hellos(h2run) + _hellos(h1run), ref_h2_hellos)}
    reqs = _requests(h2run)
    first = reqs[0] if reqs else None
    client_tls = out["tls"].get("client") or {}
    out["h2"] = compare_h2(first, ref_h2, client_tls.get("alpn"))
    if first is None:
        out["headers"] = compare_headers_refs(None, [])
        out["headers"]["protocol"] = None
    elif "akamai" in first:
        out["headers"] = compare_headers_refs(first["headers"], [r["headers"] for r in ref_h2])
        out["headers"]["protocol"] = "HTTP/2"
    else:  # HTTP/1.1 although the server offered h2: compare with Chrome's HTTP/1.1 request
        out["headers"] = compare_headers_refs(first["headers"], [r["headers"] for r in ref_h1])
        out["headers"]["protocol"] = "HTTP/1.1"
        out["headers"]["note"] = "HTTP/1.1 request, compared with Chrome's HTTP/1.1 request"
    h1reqs = _requests(h1run)
    out["headers_h1"] = compare_headers_refs(h1reqs[0]["headers"] if h1reqs else None, [r["headers"] for r in ref_h1])
    out["headers_h1"]["protocol"] = "HTTP/1.1" if h1reqs else None
    out["header_variants"] = {"h2": header_variants(h2run), "http/1.1": header_variants(h1run)}
    out["requests"] = {"h2": len(reqs), "http/1.1": len(h1reqs)}
    out["errors"] = [e for r in (h2run, h1run) if r for e in r.get("errors", [])]
    return out


# ---------------------------------------------------------------------------
# the clients (each in a subprocess)
# ---------------------------------------------------------------------------

@dataclass
class ClientSpec:
    library: str            # import name
    dist: str | None        # distribution name for the version
    target: str | None      # impersonation target, None for a baseline
    milestone: int | None   # Chrome milestone of the target

    @property
    def key(self) -> str:
        return f"{self.library}:{self.target}" if self.target else self.library


IMPERSONATING = ["tamamo", "curl_cffi", "primp", "rnet", "tls_client"]
BASELINES = ["requests", "httpx", "aiohttp"]
DISTS = {"tamamo": None, "curl_cffi": "curl_cffi", "primp": "primp", "rnet": "rnet", "tls_client": "tls_client",
         "requests": "requests", "httpx": "httpx", "aiohttp": "aiohttp"}


def _newest(names, pattern: str) -> tuple[str, int] | None:
    found = [(int(m.group(1)), n) for n in names if (m := re.fullmatch(pattern, n))]
    if not found:
        return None
    milestone, name = max(found)
    return name, milestone


def discover(library: str) -> dict:
    """The newest Chrome desktop target of a library and the Chrome milestones it has."""
    if library == "tamamo":
        from tamamo.profiles import ALL_IDENTIFIERS
        names = list(ALL_IDENTIFIERS)
        pattern = r"chrome_(\d+)"
    elif library == "curl_cffi":
        from curl_cffi.requests import BrowserType
        names = [b.value for b in BrowserType]
        pattern = r"chrome(\d+)"          # chrome154; not chrome133a, chrome152_macos, chrome131_android
    elif library == "rnet":
        import rnet
        names = [n for n in dir(rnet.Impersonate) if not n.startswith("_")]
        pattern = r"Chrome(\d+)"
    elif library == "primp":
        import primp
        names = []                        # no list in the API: try the names
        for n in range(100, 300):
            try:
                primp.Client(impersonate=f"chrome_{n}")
                names.append(f"chrome_{n}")
            except Exception:  # noqa: BLE001
                pass
        pattern = r"chrome_(\d+)"
    elif library == "tls_client":
        from tls_client.settings import CLIENT_IDENTIFIERS
        names = list(CLIENT_IDENTIFIERS)
        pattern = r"chrome_(\d+)"
    else:
        return {}
    newest = _newest(names, pattern)
    milestones = sorted({int(m.group(1)) for n in names if (m := re.fullmatch(pattern, n))})
    return {"target": newest[0], "milestone": newest[1], "milestones": milestones,
            "names": {str(int(m.group(1))): n for n in names if (m := re.fullmatch(pattern, n))}}


def library_version(library: str) -> str:
    if library == "tamamo":
        import tamamo
        return tamamo.__version__
    return importlib.metadata.version(DISTS[library])


# the one argument added to a library's defaults: primp picks a random OS (Windows,
# macOS, Linux, Android or iOS) for every client unless impersonate_os is given, and the
# reference is Chrome on Windows
PINNED_OS = {"primp": "windows"}


def fetch_args(library: str, target: str | None, ca: str) -> tuple[dict, dict]:
    """The keyword arguments of the session (or client) and of the request: the
    library's defaults for the target, trust in the server's CA (tls_client has no CA
    option: no certificate check), a timeout, and PINNED_OS."""
    if library == "tamamo":
        return {"client_identifier": target, "verify": ca}, {"timeout": 20}
    if library == "curl_cffi":
        return {"impersonate": target, "verify": ca}, {"timeout": 20}
    if library == "primp":
        return {"impersonate": target, "impersonate_os": PINNED_OS["primp"], "ca_cert_file": ca, "timeout": 20}, {}
    if library == "rnet":
        return {"impersonate": target, "verify": ca, "timeout": 20}, {}
    if library == "tls_client":
        return {"client_identifier": target}, {"insecure_skip_verify": True, "timeout_seconds": 20}
    if library == "requests":
        return {}, {"verify": ca, "timeout": 20}
    if library == "httpx":
        return {"verify": ca, "timeout": 20}, {}
    if library == "aiohttp":
        return {}, {"ssl": ca}
    raise ValueError(library)


def _ssl_context(ca: str):
    """The context httpx makes by default (ssl.create_default_context with its CA file),
    with the test CA."""
    import ssl
    return ssl.create_default_context(cafile=ca)


def _aiohttp_context(ca: str):
    """aiohttp's default verified context (connector._make_ssl_context: the default
    context and ALPN http/1.1) with the test CA, so that the ClientHello stays aiohttp's."""
    import ssl
    from aiohttp import connector
    make = getattr(connector, "_make_ssl_context", None)
    if make is not None:
        ctx = make(True)
        ctx.load_verify_locations(cafile=ca)
        return ctx
    ctx = ssl.create_default_context(cafile=ca)
    ctx.set_alpn_protocols(("http/1.1",))
    return ctx


def fetch(library: str, target: str | None, url: str, ca: str) -> int:
    """One GET with a new session and fetch_args."""
    session, request = fetch_args(library, target, ca)
    if library == "tamamo":
        import tamamo
        if not Path(tamamo.__file__).resolve().is_relative_to(ROOT):
            raise RuntimeError(f"tamamo from {tamamo.__file__}, not from {ROOT}")
        with tamamo.Session(**session) as s:
            return s.get(url, **request).status_code
    if library == "curl_cffi":
        from curl_cffi import requests as cr
        with cr.Session(**session) as s:
            return s.get(url, **request).status_code
    if library == "primp":
        import primp
        return primp.Client(**session).get(url, **request).status_code
    if library == "rnet":
        import rnet
        from rnet.blocking import BlockingClient
        session = dict(session, impersonate=getattr(rnet.Impersonate, session["impersonate"]),
                       verify=Path(session["verify"]))
        return _rnet_status(BlockingClient(**session).get(url, **request))
    if library == "tls_client":
        import tls_client
        s = tls_client.Session(**session)
        try:
            return s.get(url, **request).status_code
        finally:
            s.close()
    if library == "requests":
        import requests
        with requests.Session(**session) as s:
            return s.get(url, **request).status_code
    if library == "httpx":
        import httpx
        with httpx.Client(**dict(session, verify=_ssl_context(session["verify"]))) as c:
            return c.get(url, **request).status_code
    if library == "aiohttp":
        import asyncio
        import aiohttp

        async def go() -> int:
            async with aiohttp.ClientSession(**session) as s:
                async with s.get(url, **dict(request, ssl=_aiohttp_context(request["ssl"]))) as r:
                    await r.read()
                    return r.status
        return asyncio.run(go())
    raise ValueError(library)


def _rnet_status(resp) -> int:
    status = resp.status
    for attr in ("as_int", "as_u16"):
        if hasattr(status, attr):
            return int(getattr(status, attr)())
    m = re.search(r"\d{3}", str(status))
    return int(m.group()) if m else 0


def client_main(library: str, target: str, url: str, ca: str, count: int) -> None:
    out: dict = {"version": None, "status": [], "errors": []}
    try:
        out["version"] = library_version(library)
        if library == "tamamo":
            import tamamo
            out["file"] = tamamo.__file__
    except Exception as exc:  # noqa: BLE001
        out["errors"].append(f"version: {type(exc).__name__}: {exc}")
    for _ in range(count):
        try:
            out["status"].append(fetch(library, None if target == "-" else target, url, ca))
        except Exception as exc:  # noqa: BLE001
            out["errors"].append(f"{type(exc).__name__}: {str(exc)[:300]}")
        time.sleep(0.2)
    if library == "tamamo":
        try:
            out["native"] = native_library()
        except Exception as exc:  # noqa: BLE001
            out["errors"].append(f"native library: {type(exc).__name__}: {exc}")
    print("RESULT " + json.dumps(out), flush=True)


def native_library() -> dict:
    """The path and SHA-256 of the native library this tamamo process loaded."""
    import tamamo
    lib = getattr(tamamo, "_library", None)
    path = Path(getattr(lib, "_name", None) or tamamo._libraryPath())
    return {"name": path.name, "path": str(path), "loaded": lib is not None,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def _subprocess(args: list[str], timeout: float) -> tuple[dict | None, str]:
    try:
        p = subprocess.run([sys.executable, str(Path(__file__).resolve()), *args], capture_output=True,
                           text=True, timeout=timeout, cwd=str(ROOT), encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return None, f"timed out after {timeout:.0f} s"
    for line in p.stdout.splitlines():
        if line.startswith("RESULT "):
            return json.loads(line[7:]), ""
    return None, f"exit {p.returncode}: {(p.stderr or p.stdout).strip()[-400:]}"


def run_client(spec: ClientSpec, alpn: str, timeout: float) -> dict:
    from browser_hellos import Server, _result
    server = Server(alpn)
    try:
        url = f"https://localhost:{server.port}/"
        res, err = _subprocess(["_client", spec.library, spec.target or "-", url, server.ca, str(CONNECTIONS)], timeout)
        deadline = time.time() + 5
        while time.time() < deadline and len(server.requests) < len(server.hellos):
            time.sleep(0.1)
        time.sleep(0.3)
    finally:
        server.close()
    out = _result(server)
    out.pop("ok", None)
    out["errors"] = ([err] if err else []) + ((res or {}).get("errors") or [])
    out["status"] = (res or {}).get("status", [])
    out["version"] = (res or {}).get("version")
    for key in ("file", "native"):
        if res and res.get(key):
            out[key] = res[key]
    return out


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------

def capture_milestone(milestone: int, cache: Path, repeat: int, store: Path, reuse: bool,
                      attempts: int = 3) -> dict:
    """repeat complete captures of the milestone's build per ALPN. With reuse, the
    complete captures of the same build already in store are kept and only the missing
    ones are made. A failed capture is tried again, up to attempts failures per ALPN."""
    from browser_hellos import capture_chrome
    from h3_browsers import chrome_build
    path = store / f"chrome_{milestone}.json"
    old = json.loads(path.read_text(encoding="utf-8")) if reuse and path.exists() else {}
    keep = {alpn: [c for c in old.get(alpn, []) if capture_complete(c)][:repeat] for alpn in ALPNS}
    if old.get("build") and all(len(keep[a]) == repeat for a in ALPNS):
        print(f"  reusing {repeat} complete captures per ALPN of Chrome {old['build'].get('version')}", flush=True)
        return {"build": old["build"], **keep, "failed": {a: 0 for a in ALPNS}}
    exe, build = chrome_build(milestone, cache)
    if old.get("build", {}).get("version") != build["version"]:
        keep = {a: [] for a in ALPNS}
    out: dict = {"build": build, "failed": {}}
    for alpn in ALPNS:
        caps, failed = list(keep[alpn]), 0
        if caps:
            print(f"  Chrome {build['version']} {alpn}: reusing {len(caps)} complete captures", flush=True)
        while len(caps) < repeat and failed < attempts:
            cap = capture_chrome(exe, alpn)
            ok = capture_complete(cap)
            print(f"  Chrome {build['version']} {alpn} #{len(caps)}: complete={ok} hellos={len(cap['hellos'])}",
                  flush=True)
            if ok:
                caps.append(cap)
            else:
                failed += 1
        out[alpn] = caps
        out["failed"][alpn] = failed
    store.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return out


def plan(discovered: dict[str, dict]) -> list[ClientSpec]:
    """Each impersonating library's newest Chrome target; tamamo's newest and its
    profile of every competitor milestone it has; the baselines."""
    specs: list[ClientSpec] = []
    tam = discovered.get("tamamo") or {}
    if tam:
        specs.append(ClientSpec("tamamo", None, tam["target"], tam["milestone"]))
    for lib in IMPERSONATING[1:]:
        d = discovered.get(lib)
        if d:
            specs.append(ClientSpec(lib, DISTS[lib], d["target"], d["milestone"]))
    if tam:
        extra = sorted({s.milestone for s in specs if s.library != "tamamo"} - {tam["milestone"]})
        for m in extra:
            if str(m) in tam["names"]:
                specs.insert(1, ClientSpec("tamamo", None, tam["names"][str(m)], m))
    newest = max((s.milestone for s in specs if s.milestone), default=None)
    specs += [ClientSpec(lib, DISTS[lib], None, newest) for lib in BASELINES]
    return specs


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], capture_output=True, text=True, cwd=str(ROOT)).stdout.strip()


def os_description() -> str:
    """Windows 11 x64: Windows 11 is told from the build number (platform.release() says
    10 on Windows 11 before Python 3.12); the build itself is left out."""
    machine = {"AMD64": "x64", "x86_64": "x64", "ARM64": "Arm64", "aarch64": "Arm64"}.get(
        platform.machine(), platform.machine())
    if platform.system() != "Windows":
        return f"{platform.system()} {platform.release()} {machine}"
    parts = platform.version().split(".")
    build = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
    if build is not None and parts[0] == "10":
        name = "Windows 11" if build >= 22000 else "Windows 10"
    else:
        name = f"Windows {platform.release()}"
    return f"{name} {machine}"


def provenance() -> dict:
    """The commit of this checkout and whether tracked files differ from it."""
    return {"tamamo_commit": _git("rev-parse", "--short", "HEAD"), "tamamo_head": _git("rev-parse", "HEAD"),
            "tamamo_dirty": bool(_git("status", "--porcelain", "--untracked-files=no"))}


def run(out: Path, cache: Path, repeat: int, timeout: float, reuse: bool) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    prov = provenance()  # the checkout as the run starts
    discovered: dict[str, dict] = {}
    for lib in IMPERSONATING:
        res, err = _subprocess(["_discover", lib], 120)
        if res and res.get("target"):
            discovered[lib] = res
            print(f"{lib}: newest Chrome target {res['target']}", flush=True)
        else:
            print(f"{lib}: not available ({err or res})", flush=True)
    specs = plan(discovered)
    milestones = sorted({s.milestone for s in specs if s.milestone})
    chrome = {}
    for m in milestones:
        print(f"Chrome {m}", flush=True)
        chrome[str(m)] = capture_milestone(m, cache, repeat, out / "chrome", reuse)
    clients = []
    for spec in specs:
        entry = {"library": spec.library, "target": spec.target, "milestone": spec.milestone,
                 "baseline": spec.target is None, "runs": {}}
        for alpn in ALPNS:
            r = run_client(spec, alpn, timeout)
            entry["runs"][alpn] = r
            entry["version"] = entry.get("version") or r.get("version")
            for key in ("file", "native"):
                if r.get(key):
                    entry[key] = r[key]
            print(f"{spec.key} ({alpn} server): {len(r['hellos'])} hellos, status {r['status']}, "
                  f"errors {r['errors'][:2]}", flush=True)
        clients.append(entry)
    natives = {json.dumps(c["native"], sort_keys=True) for c in clients if c.get("native")}
    results = {
        "format": "tamamo.compare-clients", "version": 1,
        "meta": {"date": datetime.datetime.now(datetime.timezone.utc).date().isoformat(),
                 "python": platform.python_version(), "platform": platform.platform(terse=True),
                 "machine": platform.machine(), "os": os_description(), **prov,
                 "native": [json.loads(n) for n in sorted(natives)],
                 "connections": CONNECTIONS, "repeat": repeat},
        "discovered": {k: {"target": v["target"], "milestone": v["milestone"]} for k, v in discovered.items()},
        "chrome": chrome, "clients": clients,
    }
    (out / "results.json").write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out / 'results.json'}", flush=True)
    return results


# ---------------------------------------------------------------------------
# docs
# ---------------------------------------------------------------------------

LIBRARY_NAMES = {"tamamo": "tamamo", "curl_cffi": "curl_cffi", "primp": "primp", "rnet": "rnet",
                 "tls_client": "tls_client (python-tls-client)", "requests": "requests", "httpx": "httpx",
                 "aiohttp": "aiohttp"}

# an option that turns extension order randomization on, for a library whose default
# leaves it off: library -> (version the option was checked in, the option)
RANDOMIZE_OPTION = {"tls_client": ("2.0.0", "random_tls_extension_order=True")}

# facts about a library that the measurement alone doesn't show, checked in the
# version given (from the library's source and metadata): library -> (version, paragraphs)
LIBRARY_NOTES = {
    "primp": ("2.0.2", [
        "By default primp picks a random operating system (Windows, macOS, Linux, Android, or iOS) for every "
        "client, so the platform strings in its headers change from one client to the next. The comparison "
        "passes `impersonate_os=\"windows\"`, the one argument added to a library's defaults, to match the "
        "Windows reference.",
    ]),
    "rnet": ("2.4.2", [
        "rnet 2.4.2 is the latest stable release; the 3.0.0 release candidates (Emulation API) were not tested. "
        "Its target was run with its default operating system.",
    ]),
    "tls_client": ("2.0.0", [
        "`client_identifier` sets the TLS ClientHello and the HTTP/2 settings only. The request headers are the "
        "Python wrapper's generic defaults (`User-Agent: tls-client/2.0.0`, `Accept-Encoding: gzip, deflate, br`, "
        "`Accept: */*`, `Connection: keep-alive`); the project's README shows how to pass a browser's headers "
        "with `headers=` and their order with `header_order=`. The comparison measured the defaults.",
        "Extension order randomization is off by default (`random_tls_extension_order=False`); "
        "`random_tls_extension_order=True`, which the README example passes, turns it on. The comparison "
        "measured the default.",
    ]),
}

# where tamamo's profile of a milestone comes from, if not from a Chrome capture with
# scripts/browser_hellos.py: target -> source
TAMAMO_UPSTREAM = {"chrome_152": "bogdanfinn's tls-client"}


def _cell(c: dict) -> str:
    return {"match": "match", "differs": "differs", "n/a": "n/a"}[c["status"]]


def _yes(v: bool | None) -> str:
    return "n/a" if v is None else ("yes" if v else "no")


def randomized_cell(client: dict, cmp: dict) -> str:
    """Whether the order changed; for a library that has an option for it, that it is off by default."""
    rnd = cmp["tls"]["randomized"]
    option = RANDOMIZE_OPTION.get(client["library"])
    if rnd is False and option and client.get("version") == option[0]:
        return f"no (off by default; `{option[1]}` turns it on)"
    return _yes(rnd)


def _title(client: dict) -> str:
    return f"{client['library']} {client['target']}" if client["target"] else f"{client['library']} (no impersonation)"


def _slug(text: str) -> str:
    """GitHub's heading id (as tests/test_docs.py computes it)."""
    text = text.replace("`", "").replace("*", "")
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def _code(v: str) -> str:
    return "`" + v.replace("`", "'") + "`"


def _tcode(v: str) -> str:
    """A code span in a table cell: GitHub splits cells at | even inside code."""
    return _code(v).replace("|", "\\|")


def _and(items: list[str]) -> str:
    if len(items) < 3:
        return " and ".join(items)
    return ", ".join(items[:-1]) + ", and " + items[-1]


def _header_checks(cmp: dict) -> list[tuple[str, dict]]:
    """The header comparisons of a client with their labels."""
    main = cmp["headers"]
    label = "HTTP/2 headers" if main.get("protocol") != "HTTP/1.1" else "HTTP/1.1 headers to the h2 server"
    return [(label, main), ("HTTP/1.1 headers", cmp["headers_h1"])]


def platform_notes(client: dict, cmp: dict) -> list[str]:
    """Where the reference platform strings were replaced, per protocol, and requests
    whose User-Agent names an OS that no substitution applies to."""
    out = []
    adapted: dict[str, list[str]] = {}
    for label, hc in _header_checks(cmp):
        if hc.get("platform"):
            adapted.setdefault(hc["platform"], []).append(label)
    for os_name, labels in adapted.items():
        out.append(f"The target presents Chrome on {os_name}. For the {_and(labels)}, the platform strings of the "
                   f"reference (`User-Agent` and `sec-ch-ua-platform`) were replaced with those of {os_name}.")
    if client["baseline"]:
        return out
    unadapted: dict[tuple[str, str | None], list[str]] = {}
    for label, hc in _header_checks(cmp):
        if hc.get("user_agent") is not None and not hc.get("client_os"):
            unadapted.setdefault((hc["user_agent"], hc.get("named_os")), []).append(label)
    for (ua, named), labels in unadapted.items():
        what = f"names {named}, not a desktop operating system" if named else "names no operating system"
        out.append(f"The `User-Agent` of the {_and(labels)} ({_code(ua)}) {what}. No platform strings were "
                   f"replaced; {'the requests were' if len(labels) > 1 else 'the request was'} compared with the "
                   f"Windows reference as {'they are' if len(labels) > 1 else 'it is'}.")
    return out


def tls_diff_fields(a: dict, b: dict) -> list[str]:
    """The labels of the TLS fields in which two first ClientHellos differ."""
    fa, fb = a["tls"].get("features") or {}, b["tls"].get("features") or {}
    return [label for f, label in TLS_FIELDS if fa.get(f) != fb.get(f)]


def library_notes(client: dict, cmp: dict, rows: list) -> list[str]:
    """LIBRARY_NOTES (if checked in this version) and the shared upstream of tamamo's
    profile, with the measured result."""
    out = []
    lib, version = client["library"], client.get("version")
    note = LIBRARY_NOTES.get(lib)
    if note and version == note[0]:
        out.extend(note[1])
    elif note:
        out.append(f"Notes about {lib} {note[0]} are not shown because they weren't checked for {version}.")
    target = client["target"]
    upstream = TAMAMO_UPSTREAM.get(target or "")
    if upstream and lib in ("tamamo", "tls_client") and cmp["tls"].get("features"):
        other_lib = "tls_client" if lib == "tamamo" else "tamamo"
        ocmp = next((oc for c, _, oc in rows if c["library"] == other_lib and c["target"] == target
                     and oc["tls"].get("features")), None)
        if ocmp is not None:
            diff = tls_diff_fields(cmp, ocmp)
            whose = "tls_client's" if lib == "tamamo" else f"tamamo's `{target}`"
            result = (f"its first ClientHello equals {whose} in every compared field" if not diff
                      else f"its first ClientHello differs from {whose} in {_and(diff)}")
            tamamo_rnd = (cmp if lib == "tamamo" else ocmp)["tls"]["randomized"]
            tls_rnd = (ocmp if lib == "tamamo" else cmp)["tls"]["randomized"]
            tail = ("; apart from that, tamamo shuffles the extension order and tls_client by default doesn't."
                    if not diff and tamamo_rnd and tls_rnd is False else ".")
            out.append(f"tamamo's `{target}` TLS profile comes from the same upstream as tls_client, {upstream} "
                       f"(see [Add a new browser release](development.md#add-a-new-browser-release)). In this "
                       f"run {result}{tail}")
    return out


def derived_sec_ch_ua_senders(rows: list) -> list[str]:
    """The competitors that send exactly the derived sec-ch-ua in every compared request."""
    out = []
    for client, _, cmp in rows:
        if client["baseline"] or client["library"] == "tamamo":
            continue
        checks = [hc for _, hc in _header_checks(cmp) if hc["got"]]
        if checks and all(any(n.lower() == "sec-ch-ua" for n in hc["got"])
                          and not any(d["name"] == "sec-ch-ua" for d in hc["values"]["diffs"]) for hc in checks):
            out.append(f"{client['library']} `{client['target']}`")
    return out


def _versions(results: dict) -> str:
    meta = results["meta"]
    parts = []
    for c in {c["library"]: c for c in results["clients"]}.values():
        if not c.get("version"):
            continue
        if c["library"] == "tamamo":
            text = f"tamamo {c['version']} from commit `{meta['tamamo_commit']}`"
            if meta.get("tamamo_dirty"):
                text += " with uncommitted changes"
            natives = meta.get("native") or []
            if natives:
                text += " (" + "; ".join(f"`{n['name']}` SHA-256 `{n['sha256']}`" for n in natives) + ")"
            parts.append(text)
        else:
            parts.append(f"{LIBRARY_NAMES[c['library']]} {c['version']}")
    return _and(parts)


def _numbers(n: int) -> str:
    return {1: "once", 2: "twice"}.get(n, f"{n} times")


def render(results: dict) -> str:
    meta, chrome = results["meta"], results["chrome"]
    rows = []
    for client in results["clients"]:
        ch = chrome.get(str(client["milestone"]), {})
        rows.append((client, ch, compare_client(client, ch)))
    builds = ", ".join(sorted({ch["build"]["version"] for ch in chrome.values()},
                              key=lambda v: [int(x) for x in v.split(".")]))
    counts = {m: {alpn: len(reference(ch, alpn)[1]) for alpn in ALPNS} for m, ch in chrome.items()}
    all_counts = {n for c in counts.values() for n in c.values()}
    os_name = meta.get("os") or meta["platform"]
    L: list[str] = []
    add = L.append
    add("# How tamamo compares with other clients")
    add("")
    add("<!-- generated by scripts/compare_clients.py docs from tests/fixtures/compare_results.json.gz; "
        "do not edit -->")
    add("")
    add("Several Python HTTP clients say that they impersonate Chrome. This page shows how close each one comes to "
        "the real Chrome build it names, field by field, and lists every difference that was measured, tamamo's "
        "included.")
    add("")
    add("## How the comparison was made")
    add("")
    add(f"On {meta['date']}, on {os_name} with Python {meta['python']}, each client sent one `GET` request for "
        f"`https://localhost:PORT/` to a TLS server on 127.0.0.1. The server recorded the TLS ClientHello as it "
        f"arrived and the first request: the HTTP/2 preface and the `HEADERS` frame, or the HTTP/1.1 request head. "
        f"Each client used its newest Chrome desktop target with the library's defaults for that target. No headers "
        f"were added. The only argument added to a library's defaults is primp's `impersonate_os=\"windows\"`, "
        f"because primp otherwise picks a random operating system for every client. All clients trusted the "
        f"server's certificate authority, except tls_client, which has no option for it and ran with "
        f"`insecure_skip_verify=True`. Every client ran in a subprocess of its own, with {meta['connections']} "
        f"connections to a server that selects `h2` and {meta['connections']} to one that selects `http/1.1`, each "
        f"with a new session. Versions: {_versions(results)}.")
    add("")
    times = (f"{_numbers(next(iter(all_counts)))} per server" if len(all_counts) == 1
             else "the number of times given in the reference table")
    add(f"The reference is the Chrome for Testing build of the same milestone ({builds}), run headless "
        f"(`--headless=new`) with a new profile against the same servers, {times}. "
        f"Chrome shuffles its TLS extensions and draws new GREASE values on every connection, so extensions are "
        f"compared as a set and GREASE values are ignored. A TLS field matches when it equals the field of any "
        f"of the reference captures. For HTTP/2 and for the headers, each aspect is compared with one reference "
        f"capture: the first one the client matches in that aspect, or else the first capture, whose values are "
        f"the ones shown. The port in `Host` and `:authority` is ignored.")
    add("")
    add(f"The TLS fields are those of the client's first connection. The script also compares the ClientHellos "
        f"of all {2 * meta['connections']} connections of a client with each other: a client section lists every "
        f"field that changes between them, and the extension order counts as randomized if it changes between "
        f"any two. The HTTP/2 fingerprint and the headers are those of the first request to each server; a "
        f"client section says if the other requests sent other headers.")
    add("")
    add("Headless Chrome for Testing differs from headed, branded Chrome in two header values, and the "
        "reference was corrected for both before the comparison:")
    add("")
    add("* `User-Agent` says `HeadlessChrome/...`. It was replaced with `Chrome/...`.")
    add("* `sec-ch-ua` lists only the `Chromium` brand and a GREASE brand. Branded Chrome adds the "
        "`Google Chrome` brand, and Chromium orders the three brands by a fixed permutation chosen by the major "
        "version. The script adds the `Google Chrome` brand where that permutation puts it, and keeps the GREASE "
        "brand and its version from the capture. This value is derived from Chromium's source code, not "
        "captured from branded Chrome.")
    add("")
    add("Some targets present Chrome on macOS or Linux. For those requests, the platform in the reference "
        "`User-Agent` (`Windows NT 10.0; Win64; x64`) and `sec-ch-ua-platform` (`\"Windows\"`) was replaced with "
        "the values Chrome sends on that operating system, so that only the rest of the headers is compared. The "
        "client sections say for which protocol this applies, and also name any request whose `User-Agent` "
        "names no desktop operating system: those were compared with the Windows reference as they are.")
    add("")
    add("requests, httpx, and aiohttp don't impersonate a browser. They are included as baselines and compared "
        "with the newest Chrome build.")
    add("")
    add("## Summary")
    add("")
    add("The server selected `h2` if the client offered it. *Randomized order* tells whether the extension order "
        "changed between the client's connections; real Chrome changes it on every connection. *Header order* "
        "compares the names of the request headers other than pseudo-headers, in order and with their case; a "
        "missing or extra header makes it differ. *Values of common headers* compares the value of each header "
        "that both the client and Chrome sent.")
    add("")
    add("| Client | Version | Target | Real Chrome build | JA4 | TLS extension set | Randomized order | Akamai (HTTP/2) | Header order | Values of common headers |")
    add("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for client, ch, cmp in rows:
        f = cmp["tls"]["fields"]
        link = f"[{LIBRARY_NAMES[client['library']].split(' ')[0]}](#{_slug(_title(client))})"
        add(f"| {link} | {client.get('version') or 'n/a'} | {_code(client['target']) if client['target'] else 'none'} "
            f"| {ch.get('build', {}).get('version', 'n/a')} | {_cell(f['ja4'])} | {_cell(f['extensions'])} "
            f"| {randomized_cell(client, cmp)} | {_cell(cmp['h2'])} | {_cell(cmp['headers']['order'])} "
            f"| {_cell(cmp['headers']['values'])} |")
    add("")
    add("### Over HTTP/1.1")
    add("")
    add("With a server that selects `http/1.1`, Chrome sends other headers in another order. This table compares "
        "each client's HTTP/1.1 request with Chrome's. The ClientHello is compared above.")
    add("")
    add("| Client | Target | Header order | Values of common headers |")
    add("| --- | --- | --- | --- |")
    for client, ch, cmp in rows:
        h1 = cmp["headers_h1"]
        add(f"| {client['library']} | {_code(client['target']) if client['target'] else 'none'} "
            f"| {_cell(h1['order'])} | {_cell(h1['values'])} |")
    add("")
    add("## Reference captures")
    add("")
    add("| Milestone | Build | Captures (h2 + http/1.1) | JA4 | Akamai fingerprint | Extension order randomized |")
    add("| --- | --- | --- | --- | --- | --- |")
    for m in sorted(chrome, key=int):
        ch = chrome[m]
        hellos, reqs = reference(ch, "h2")
        feats = [tls_features(h) for h in hellos]
        ja4 = ", ".join(sorted({x["ja4"] for x in feats})) or "n/a"
        ak = ", ".join(sorted({r["akamai"] for r in reqs if "akamai" in r})) or "n/a"
        add(f"| {m} | {ch['build']['version']} | {counts[m]['h2']} + {counts[m]['http/1.1']} | {_tcode(ja4)} "
            f"| {_tcode(ak)} | {_yes(randomizes([x['order'] for x in feats]))} |")
    add("")
    add("## Differences per client")
    add("")
    add("Each section lists the fields that differ from the real Chrome build, then the fields that match. "
        "*Chrome* in a difference is the value of the reference capture.")
    for client, ch, cmp in rows:
        add("")
        add(f"### {_title(client)}")
        add("")
        build = ch.get("build", {}).get("version", "n/a")
        kind = "baseline, compared with" if client["baseline"] else "compared with"
        add(f"{LIBRARY_NAMES[client['library']]} {client.get('version') or ''}, {kind} Chrome {build}.")
        add("")
        for paragraph in library_notes(client, cmp, rows) + platform_notes(client, cmp):
            add(paragraph)
            add("")
        for label, hc in _header_checks(cmp):
            if hc.get("note"):
                add(f"The first request to the h2 server: {hc['note']}.")
                add("")
        for alpn, n in cmp["header_variants"].items():
            if n > 1:
                add(f"The {cmp['requests'][alpn]} requests to the {alpn} server sent {n} different header lists; "
                    f"the first one was compared.")
                add("")
        if cmp["errors"]:
            for e in cmp["errors"][:3]:
                add(f"* Error: {_code(e[:200])}")
            add("")
        diffs, matches = [], []
        tls = cmp["tls"]
        for field, label in TLS_FIELDS:
            c = tls["fields"][field]
            (diffs if c["status"] == "differs" else matches if c["status"] == "match" else []).append(
                (f"TLS {label}", c["detail"]))
        rnd, crnd = tls["randomized"], tls["chrome_randomized"]
        if rnd is not None and crnd is not None:
            if rnd == crnd:
                matches.append(("TLS extension order randomized per connection", ""))
            else:
                diffs.append(("TLS extension order randomized per connection",
                              f"{'yes' if rnd else 'no, the same order on every connection'}, "
                              f"Chrome {'yes' if crnd else 'no'}"))
        labels = dict(TLS_FIELDS)
        for field, values in tls.get("varying", {}).items():
            diffs.append((f"TLS {labels[field]} between connections",
                          "changes: " + ", ".join(_code(v if isinstance(v, str) else json.dumps(v)) for v in values)))
        h2 = cmp["h2"]
        if h2.get("parts"):
            for name, c in h2["parts"].items():
                (diffs if c["status"] == "differs" else matches).append((f"HTTP/2 {name}", c["detail"]))
        elif h2["status"] == "differs":
            diffs.append(("HTTP/2", h2["detail"]))
        for label, hc in _header_checks(cmp):
            if hc["order"]["status"] == "match":
                matches.append((f"Header order ({label})", ""))
            elif hc["order"]["status"] == "differs":
                diffs.append((f"Header order ({label})", hc["order"]["detail"]))
            if hc["values"]["status"] == "match":
                matches.append((f"Values of common headers ({label})", ""))
            elif hc["values"]["status"] == "differs":
                vals = "; ".join(f"{_code(d['name'])}: {_code(d['got'])}, Chrome {_code(d['want'])}"
                                 for d in hc["values"]["diffs"])
                diffs.append((f"Values of common headers ({label})", vals))
        if h2.get("akamai"):
            add(f"Akamai fingerprint: {_code(h2['akamai'])}. JA4: {_code(tls['client']['ja4'])}.")
            add("")
        elif tls.get("client"):
            add(f"JA4: {_code(tls['client']['ja4'])}.")
            add("")
        if diffs:
            add("Differences:")
            add("")
            for name, detail in diffs:
                add(f"* {name}: {detail or 'differs'}")
        else:
            add("No differences were measured.")
        add("")
        add("Matches: " + (", ".join(n for n, _ in matches) if matches else "none") + ".")
        for label, hc in _header_checks(cmp):
            if hc["order"]["status"] == "differs":
                add("")
                add(f"Header order ({label}), client: {_code(', '.join(hc['got']))}.")
                add(f"Chrome: {_code(', '.join(hc['want']))}.")
    add("")
    add("## Limitations")
    add("")
    add("* Each client sent one `GET` request for a document. Other requests, such as `fetch()`, form posts, "
        "or requests for images and scripts, send other headers and priorities, and weren't compared.")
    add("* HTTP/3 and QUIC weren't measured. The server offered only TCP.")
    add("* The TCP/IP layer (TTL, window size, TCP options) wasn't measured. On loopback it shows the operating "
        "system of the test machine, not the library.")
    add("* The reference is headless Chrome for Testing on Windows with a new profile. The comparison assumes "
        "that, apart from the `User-Agent` and `sec-ch-ua` values corrected as described above, headed Chrome "
        "sends the same request; that wasn't measured here. The reference wasn't a headed, branded Chrome with "
        "a used profile, extensions, or field trials, which can change the ClientHello and the headers.")
    add("* tamamo's `chrome_160` profile was captured from Chrome for Testing 160.0.8195.19 with the same "
        "capture server (`scripts/browser_hellos.py`) that recorded the reference, so this comparison is not "
        "independent for that target. tamamo's `chrome_152` TLS and HTTP/2 profile comes from bogdanfinn's "
        "tls-client, but its headers were checked against a headless capture of Chrome for Testing 152 "
        "(`tests/fixtures/browser_headers.json`) and its HTTP/3 profile was captured from Chrome for Testing "
        "152.0.7977.82, so the comparison isn't fully independent for that target either. The profiles of the other "
        "libraries were made with their own tools.")
    senders = derived_sec_ch_ua_senders(rows)
    favour = (f" In its favour, {_and(senders)} send exactly the derived value with three brands."
              if senders else "")
    add("* tamamo's `sec-ch-ua` uses the same Chromium permutation as the derivation of the reference value "
        "(`sec_ch_ua` in `tamamo/profiles.py`), so a match in that header is not independent evidence for "
        f"tamamo.{favour}")
    add("* For targets that present Chrome on macOS or Linux, the reference is Windows Chrome with the platform "
        "strings of that operating system, not a capture from it.")
    add("* TLS session resumption, `0-RTT`, and the second request on a connection weren't measured: every "
        "connection was the first one of a new session.")
    add("* A field matches when it equals the reference. The comparison doesn't say how a particular server "
        "or anti-bot service weighs a difference.")
    add("* The results are for the versions listed above, on one machine. Libraries change their targets and "
        "defaults between versions; rerun the script to check current versions.")
    add("")
    add("## Run the comparison")
    add("")
    add("The page is generated from `tests/fixtures/compare_results.json.gz`: the measured results with the "
        "bytes that are random on every connection zeroed. To measure again, install the clients in a virtual "
        "environment together with `cryptography` and `hpack`, then run the script from the root of a tamamo "
        "checkout. It downloads the Chrome for Testing builds it needs into `TAMAMO_BROWSER_CACHE`, or into "
        "`tamamo-browsers` in the system's temporary directory. Write the results outside the checkout:")
    add("")
    add("```shell")
    add("python scripts/compare_clients.py run --out ../tamamo-compare")
    add("python scripts/compare_clients.py docs ../tamamo-compare --write")
    add("```")
    add("")
    add("`docs --write` writes this page and the trimmed results file.")
    add("")
    return "\n".join(L)


# ---------------------------------------------------------------------------
# the results file
# ---------------------------------------------------------------------------

def zero_random(hello_hex: str) -> str:
    """The ClientHello with the bytes that are random on every connection zeroed: the
    random, the session ID, the key exchange of each key share, and the encapsulated
    key and payload of a GREASE ECH extension. Lengths and everything else stay."""
    b = bytearray.fromhex(hello_hex)
    p = 9 + 2  # record header, handshake header, legacy version
    b[p:p + 32] = bytes(32)
    p += 32
    sid = b[p]
    b[p + 1:p + 1 + sid] = bytes(sid)
    p += 1 + sid
    p += 2 + int.from_bytes(b[p:p + 2], "big")
    p += 1 + b[p]
    end = p + 2 + int.from_bytes(b[p:p + 2], "big")
    p += 2
    while p + 4 <= end:
        t, n = int.from_bytes(b[p:p + 2], "big"), int.from_bytes(b[p + 2:p + 4], "big")
        d = p + 4
        if t == 51:  # key_share: list length, then group, length, key exchange
            q = d + 2
            while q + 4 <= d + n:
                kl = int.from_bytes(b[q + 2:q + 4], "big")
                b[q + 4:q + 4 + kl] = bytes(kl)
                q += 4 + kl
        elif t == 65037 and n > 0 and b[d] == 0:  # outer ECH: type, suite, config id, enc, payload
            q = d + 1 + 4 + 1
            el = int.from_bytes(b[q:q + 2], "big")
            b[q + 2:q + 2 + el] = bytes(el)
            q += 2 + el
            pl = int.from_bytes(b[q:q + 2], "big")
            b[q + 2:q + 2 + pl] = bytes(pl)
        p = d + n
    return b.hex()


def trim_results(results: dict) -> dict:
    """The results the page needs: zero_random on every ClientHello, of each Chrome
    capture only the first ClientHello and the request for the page (all reference()
    uses), and no local paths. The features compared don't change (checked)."""
    out = copy.deepcopy(results)
    # local paths (of this checkout and its native library) aren't shown
    for client in out["clients"]:
        client.pop("file", None)
        client.get("native", {}).pop("path", None)
        for run in client.get("runs", {}).values():
            if run:
                run.pop("file", None)
                run.get("native", {}).pop("path", None)
    for native in out["meta"].get("native", []):
        native.pop("path", None)
    for ch in out["chrome"].values():
        for alpn in ALPNS:
            for cap in ch.get(alpn, []):
                cap["hellos"] = cap["hellos"][:1]
                cap["requests"] = [r for r in cap["requests"] if "error" not in r and "headers" in r
                                   and _is_document(r)][:1]
    runs = [run for c in out["clients"] for run in c.get("runs", {}).values() if run]
    caps = [cap for ch in out["chrome"].values() for alpn in ALPNS for cap in ch.get(alpn, [])]
    for holder in runs + caps:
        trimmed = [zero_random(h) for h in holder["hellos"]]
        for old, new in zip(holder["hellos"], trimmed):
            if tls_features(bytes.fromhex(old)) != tls_features(bytes.fromhex(new)):
                raise ValueError("zero_random changed the features of a ClientHello")
        holder["hellos"] = trimmed
    return out


README = ROOT / "README.md"
README_START = "<!-- comparison table: generated by scripts/compare_clients.py docs --write; do not edit -->"
README_END = "<!-- end of comparison table -->"


def readme_table(results: dict) -> str:
    """The summary table of the page, for the README, between its markers."""
    chrome = results["chrome"]
    lines = [README_START,
             "| Client | Target | JA4 | Randomized extension order | Akamai (HTTP/2) | Header order | Header values |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    for client in results["clients"]:
        cmp = compare_client(client, chrome.get(str(client["milestone"]), {}))
        f = cmp["tls"]["fields"]
        target = _code(client["target"]) if client["target"] else "none"
        lines.append(f"| {LIBRARY_NAMES[client['library']].split(' ')[0]} {client.get('version') or ''} | {target} "
                     f"| {_cell(f['ja4'])} | {randomized_cell(client, cmp)} | {_cell(cmp['h2'])} "
                     f"| {_cell(cmp['headers']['order'])} | {_cell(cmp['headers']['values'])} |")
    lines.append(README_END)
    return "\n".join(lines)


def with_readme_table(readme: str, results: dict) -> str:
    """The README with the table between its markers replaced."""
    start, end = readme.index(README_START), readme.index(README_END) + len(README_END)
    return readme[:start] + readme_table(results) + readme[end:]


def write_results_file(results: dict, path: Path = RESULTS_FILE) -> None:
    data = json.dumps(trim_results(results), separators=(",", ":"), sort_keys=True).encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0, compresslevel=9) as gz:
            gz.write(data)


def load_results(path: Path) -> dict:
    """A results directory (its results.json), a results.json, or a .json.gz."""
    if path.is_dir():
        path = path / "results.json"
    raw = path.read_bytes()
    if path.suffix == ".gz":
        raw = gzip.decompress(raw)
    return json.loads(raw.decode("utf-8"))


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "_client":
        client_main(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6]))
        return
    if len(sys.argv) > 1 and sys.argv[1] == "_discover":
        try:
            res = discover(sys.argv[2])
        except Exception as exc:  # noqa: BLE001
            res = {"error": f"{type(exc).__name__}: {exc}"}
        print("RESULT " + json.dumps(res), flush=True)
        return
    tmp = Path(tempfile.gettempdir())
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="capture Chrome and run every client")
    r.add_argument("--out", default=str(tmp / "tamamo-compare"),
                   help="directory for results.json and the Chrome captures (default: %(default)s)")
    r.add_argument("--cache", default=os.environ.get("TAMAMO_BROWSER_CACHE") or str(tmp / "tamamo-browsers"),
                   help="Chrome for Testing builds (default: TAMAMO_BROWSER_CACHE or %(default)s)")
    r.add_argument("--repeat", type=int, default=2, help="captures per Chrome milestone and ALPN")
    r.add_argument("--timeout", type=float, default=90, help="seconds per client subprocess")
    r.add_argument("--reuse-chrome", action="store_true",
                   help="keep the complete Chrome captures already in --out, capture the rest again")
    d = sub.add_parser("docs", help="print docs/comparison.md from the results (--write: and the README table)")
    d.add_argument("results", nargs="?", default=str(RESULTS_FILE),
                   help="a results directory, results.json or .json.gz (default: %(default)s)")
    d.add_argument("--write", action="store_true",
                   help=f"write {DOC.relative_to(ROOT).as_posix()} (and, from other results, "
                        f"{RESULTS_FILE.relative_to(ROOT).as_posix()})")
    args = ap.parse_args()
    if args.command == "run":
        run(Path(args.out), Path(args.cache), args.repeat, args.timeout, args.reuse_chrome)
        return
    path = Path(args.results)
    results = load_results(path)
    text = render(results)
    if args.write:
        DOC.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {DOC}")
        README.write_text(with_readme_table(README.read_text(encoding="utf-8"), results), encoding="utf-8",
                          newline="\n")
        print(f"wrote the table in {README}")
        if path.resolve() != RESULTS_FILE.resolve():
            write_results_file(results)
            print(f"wrote {RESULTS_FILE} ({RESULTS_FILE.stat().st_size} bytes)")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
