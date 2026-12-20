"""The recordings of Apple clients that the Apple profiles are checked against.

device_capture.py logs (an iPhone, the iOS Simulator, Safari on a Mac) hold every
ClientHello, HTTP/2 preface and request header list a client sent. This script takes
what each recorded client sent out of them, by user agent, into
tests/fixtures/apple_captures.json: the evidence for tests/test_apple_captures.py,
which checks each Apple profile against the recordings that
tests/fixtures/apple_provenance.toml names for it, and for docs/provenance.md.

  python scripts/apple_reference.py [--logs DIR]   # rewrite the fixture from the logs
  python scripts/apple_reference.py --docs         # rewrite docs/provenance.md

DIR defaults to TAMAMO_CAPTURES, or captures in the current directory. The logs are
not in the repository (they are large and hold the addresses of the network they
were recorded on); the fixture keeps, per client, the distinct ClientHellos (without
PSK), HTTP/2 prefaces and request header lists, with host names replaced by
capture.test and Accept-Language set to LANGUAGE, and the SHA-256 of each log it read.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import socket
import sys
import threading
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "apple_captures.json"
PROVENANCE = ROOT / "tests" / "fixtures" / "apple_provenance.toml"
DOC = ROOT / "docs" / "provenance.md"
DEFAULT_LOGS = Path(os.environ.get("TAMAMO_CAPTURES", "captures"))

_IPHONE13 = {"device": "iPhone 13 Pro", "phone": True}
_IPHONE8 = {"device": "iPhone 8", "phone": True}
_PHONE_LOGS_26 = ["capture-20261209-124836.jsonl", "capture-20261209-134359-tcp9443.jsonl"]
_SIM_18_26 = ["gh-sim-intel-20261210/capture-20261209-211334.jsonl",
              "gh-sim-intel-20261210-r2/capture-20261209-222626.jsonl"]
_SIM_17_18 = ["gh-ios18-20261210-mac26intel/captures-macos-26-intel/capture-20261210-201259.jsonl",
              "gh-ios18-20261210/captures-macos-15-intel/capture-20261210-201505.jsonl"]
_SIM_26_MAC26 = ["gh-sim-macos26-20261210/capture-20261210-012300.jsonl"]
_SIM = "iPhone XS Max (iOS Simulator)"
_MAC_SAFARI = r"^Mozilla/5\.0 \(Macintosh; Intel Mac OS X 10_15_7\) AppleWebKit/605\.1\.15 \(KHTML, like Gecko\) Version/{v} Safari/605\.1\.15$"

# capture id -> the client: what it is, the logs (relative to --logs) and the user agent
# (regex) of its requests; "phone": the logs also hold a few requests of the computer that
# ran the capture, so only the address that sent most of the client's requests counts
CAPTURES: dict[str, dict] = {
    "iphone-ios16.7.8-safari": {**_IPHONE8, "os": "iOS 16.7.8", "client": "Safari 16.6",
                                "logs": ["capture-20261209-193318.jsonl", "capture-20261209-194540.jsonl"],
                                "ua": r"iPhone OS 16_7_8 like .*Version/16\.6 Mobile/"},
    "iphone-ios16.7.16-safari": {**_IPHONE8, "os": "iOS 16.7.16", "client": "Safari 16.6.2",
                                 "logs": ["capture-20261209-203616.jsonl"],
                                 "ua": r"iPhone OS 16_7_16 like .*Version/16\.6\.2 Mobile/"},
    "iphone-ios16.7.8-shortcuts": {**_IPHONE8, "os": "iOS 16.7.8", "client": "Shortcuts (URLSession)",
                                   "logs": ["capture-20261209-194540.jsonl"],
                                   "ua": r"^BackgroundShortcutRunner/1505\.3\.0\.2\.3 CFNetwork/1410\.1 "},
    "iphone-ios16.7.16-shortcuts": {**_IPHONE8, "os": "iOS 16.7.16", "client": "Shortcuts (URLSession)",
                                    "logs": ["capture-20261209-203616.jsonl"],
                                    "ua": r"^BackgroundShortcutRunner/1505\.3\.0\.2\.4 CFNetwork/1410\.1 "},
    "iphone-ios26.6.1-safari": {**_IPHONE13, "os": "iOS 26.6.1", "client": "Safari 26.6.1",
                                "logs": ["capture-20261209-122857.jsonl", "capture-20261209-124836.jsonl"],
                                "ua": r"Version/26\.6\.1 Mobile/"},
    "iphone-ios26.7.3-safari": {**_IPHONE13, "os": "iOS 26.7.3", "client": "Safari 26.6.3",
                                "logs": _PHONE_LOGS_26, "ua": r"Version/26\.6\.3 Mobile/"},
    "iphone-ios27.2.1-safari": {**_IPHONE13, "os": "iOS 27.2.1", "client": "Safari 27.2",
                                "logs": _PHONE_LOGS_26, "ua": r"Version/27\.2 Mobile/"},
    "iphone-ios26.6.1-chrome": {**_IPHONE13, "os": "iOS 26.6.1", "client": "Chrome 159 on iOS",
                                "logs": _PHONE_LOGS_26, "ua": r"iPhone OS 26_6_1 like .*CriOS/"},
    "iphone-ios26.7.3-chrome": {**_IPHONE13, "os": "iOS 26.7.3", "client": "Chrome 159 on iOS",
                                "logs": _PHONE_LOGS_26, "ua": r"iPhone OS 26_7_3 like .*CriOS/"},
    "iphone-ios27.2.1-chrome": {**_IPHONE13, "os": "iOS 27.2.1", "client": "Chrome 159 on iOS",
                                "logs": _PHONE_LOGS_26, "ua": r"iPhone OS 27_2_1 like .*CriOS/"},
    "iphone-ios26.6.1-shortcuts": {**_IPHONE13, "os": "iOS 26.6.1", "client": "Shortcuts (URLSession)",
                                   "logs": _PHONE_LOGS_26, "ua": r"CFNetwork/3860\.700\.1 "},
    "iphone-ios26.7.3-shortcuts": {**_IPHONE13, "os": "iOS 26.7.3", "client": "Shortcuts (URLSession)",
                                   "logs": _PHONE_LOGS_26, "ua": r"CFNetwork/3860\.700\.2 "},
    "iphone-ios27.2.1-shortcuts": {**_IPHONE13, "os": "iOS 27.2.1", "client": "Shortcuts (URLSession)",
                                   "logs": _PHONE_LOGS_26, "ua": r"CFNetwork/3896\.200\.61 "},
    "sim-ios17.0-safari": {"device": _SIM, "os": "iOS 17.0 (21A328)", "client": "Safari 17.0",
                           "logs": _SIM_17_18, "ua": r"iPhone OS 17_0 like .*Version/17\.0 Mobile/"},
    "sim-ios17.0-urlsession": {"device": _SIM, "os": "iOS 17.0 (21A328)",
                               "client": "URLSession (a command-line tool)",
                               "logs": _SIM_17_18, "ua": r"^urlsession-sim .*CFNetwork/1474 "},
    "sim-ios18.0-safari": {"device": _SIM, "os": "iOS 18.0 (22A3351)", "client": "Safari 18.0",
                           "logs": _SIM_17_18, "ua": r"iPhone OS 18_0 like .*Version/18\.0 Mobile/"},
    "sim-ios18.0-urlsession": {"device": _SIM, "os": "iOS 18.0 (22A3351)",
                               "client": "URLSession (a command-line tool)",
                               "logs": _SIM_17_18, "ua": r"^urlsession-sim .*CFNetwork/1568\.100\.1 "},
    "sim-ios18.5-safari": {"device": _SIM, "os": "iOS 18.5", "client": "Safari 18.5",
                           "logs": _SIM_18_26, "ua": r"Version/18\.5 Mobile/"},
    "sim-ios18.6-safari": {"device": _SIM, "os": "iOS 18.6", "client": "Safari 18.6",
                           "logs": _SIM_18_26, "ua": r"Version/18\.6 Mobile/"},
    "sim-ios26.0.1-safari": {"device": _SIM, "os": "iOS 26.0.1", "client": "Safari 26.0.1",
                             "logs": _SIM_18_26, "ua": r"Version/26\.0\.1 Mobile/"},
    "sim-ios26.1-safari": {"device": _SIM, "os": "iOS 26.1", "client": "Safari 26.1",
                           "logs": _SIM_18_26, "ua": r"Version/26\.1 Mobile/"},
    "sim-ios26.2-safari": {"device": _SIM, "os": "iOS 26.2", "client": "Safari 26.2",
                           "logs": _SIM_18_26 + _SIM_26_MAC26, "ua": r"Version/26\.2 Mobile/"},
    "sim-ios26.4-safari": {"device": _SIM, "os": "iOS 26.4.1", "client": "Safari 26.4",
                           "logs": _SIM_26_MAC26, "ua": r"Version/26\.4 Mobile/"},
    "sim-ios26.5-safari": {"device": _SIM, "os": "iOS 26.5", "client": "Safari 26.5",
                           "logs": _SIM_26_MAC26, "ua": r"Version/26\.5 Mobile/"},
    "mac-macos15.7.9-safari": {"device": "GitHub macos-15-intel runner", "os": "macOS 15.7.9",
                               "client": "Safari 26.6",
                               "logs": ["gh-mac-20261210/macos-15-intel/capture-20261210-034939.jsonl",
                                        *_SIM_18_26, _SIM_17_18[1]],
                               "ua": _MAC_SAFARI.format(v=r"26\.6")},
    "mac-macos26.6.1-safari": {"device": "GitHub macos-26-intel runner", "os": "macOS 26.6.1",
                               "client": "Safari 26.6",
                               "logs": ["gh-mac-20261210/macos-26-intel/capture-20261210-034740.jsonl"],
                               "ua": _MAC_SAFARI.format(v=r"26\.6")},
    "mac-macos26.7.2-safari": {"device": "GitHub macos-26 runner (arm64)", "os": "macOS 26.7.2",
                               "client": "Safari 27.2",
                               "logs": ["gh-mac-20261210/macos-26/capture-20261210-034608.jsonl", *_SIM_26_MAC26],
                               "ua": _MAC_SAFARI.format(v=r"27\.2")},
    "mac-macos26.7.3-safari": {"device": "GitHub macos-26-intel runner", "os": "macOS 26.7.3",
                               "client": "Safari 27.2", "logs": [_SIM_17_18[0]],
                               "ua": _MAC_SAFARI.format(v=r"27\.2")},
}

# host names of the capture servers, replaced in header values
_HOSTS = re.compile(r"tamamo-capture\.(?:local|test)|[0-9-]+\.sslip\.io|(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])|localhost")
# the locale of the recording device is not part of the profile: every recording has
# the Accept-Language of an English one
LANGUAGE = "en-US,en;q=0.9"


def _grease(v) -> bool:
    return isinstance(v, int) and (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def _g(values: list) -> list:
    return ["GREASE" if _grease(v) else v for v in values]


def normalize_hello(h: dict) -> dict:
    """A ClientHello as compared: GREASE values named, without server_name (0) and
    padding (21), whose presence and length follow the host name."""
    data = {("GREASE" if k.isdigit() and _grease(int(k)) else k): v
            for k, v in h.get("extension_data", {}).items() if k not in ("0", "21")}
    return {
        "legacy_version": h["legacy_version"],
        "ciphers": _g(h["ciphers"]),
        "extensions": [e for e in _g(h["extensions"]) if e not in (0, 21)],
        "groups": _g(h["groups"]),
        "signature_algorithms": h["signature_algorithms"],
        "versions": _g(h["versions"]),
        "key_share": [["GREASE" if _grease(g) else g, n] for g, n in h["key_share"]],
        "alpn": h["alpn"],
        "extension_data": data,
    }


def h2_preface(r: dict) -> dict:
    """The HTTP/2 preface as compared: the Akamai fingerprint, the priority of the first
    HEADERS frame, and the frames before it (without the SETTINGS ACK, which is sent
    whenever the server's SETTINGS arrive)."""
    frames = []
    for f in r["frames"]:
        if f["type"] == 4 and f["flags"] & 1:
            continue
        frames.append([f["type"], f["flags"], f["stream"]])
        if f["type"] == 1:
            break
    return {"akamai": r["akamai"], "header_priority": r.get("header_priority"), "frames": frames}


def _value(v: str) -> str:
    return _HOSTS.sub("capture.test", v)


def _header(k: str, v: str) -> list[str]:
    return [k, LANGUAGE if k.lower() == "accept-language" else _value(v)]


def request_kind(method: str, path: str) -> str:
    p = path.split("?", 1)[0]
    if method == "POST":
        return "fetch" if p.startswith("/api/") else "form"
    return {"/style.css": "stylesheet", "/pixel.png": "image", "/app.js": "script", "/favicon.ico": "favicon",
            "/api/xhr": "xhr", "/api/fetch": "fetch", "/urlsession": "navigation"}.get(
        p, "navigation" if p in ("/", "/page2", "/auto") or p.startswith("/auto/") else "other")


def extract(logs_dir: Path) -> dict:
    out: dict = {"logs": {}, "captures": {}}
    by_log: dict[str, list[dict]] = {}
    for cid, c in CAPTURES.items():
        for name in c["logs"]:
            if name not in by_log:
                path = logs_dir / name
                raw = path.read_bytes()
                by_log[name] = [json.loads(x) for x in raw.decode("utf-8").splitlines() if x.strip()]
                times = [r["time"] for r in by_log[name]]
                out["logs"][name] = {"sha256": hashlib.sha256(raw).hexdigest(), "records": len(times),
                                     "from": min(times), "to": max(times)}
    for cid, c in CAPTURES.items():
        hellos: collections.Counter = collections.Counter()
        hello_kinds: dict[str, set] = collections.defaultdict(set)
        prefaces: collections.Counter = collections.Counter()
        requests: dict[tuple, dict] = {}
        agents: collections.Counter = collections.Counter()
        protocols: collections.Counter = collections.Counter()
        dates: set[str] = set()
        for name in c["logs"]:
            recs = by_log[name]
            # a TCP connection is one peer address and port: its requests name the client
            conn_ua: dict[str, str] = {}
            conn_kinds: dict[str, list] = collections.defaultdict(list)  # in the order sent
            senders: collections.Counter = collections.Counter()  # address -> requests of this client
            for r in recs:
                if r["kind"] == "request" and r.get("peer"):
                    ua = next((v for k, v in r["headers"] if k.lower() == "user-agent"), "")
                    if r["peer"] not in conn_ua:
                        conn_ua[r["peer"]] = ua
                    conn_kinds[r["peer"]].append(request_kind(r["method"], r["path"]))
                    if re.search(c["ua"], ua):
                        senders[r["peer"].rsplit(":", 1)[0]] += 1
            device = senders.most_common(1)[0][0] if c.get("phone") and senders else None

            def from_device(peer: str) -> bool:
                return device is None or peer.rsplit(":", 1)[0] == device

            def mine(r) -> bool:
                peer = r.get("peer") or ""
                return from_device(peer) and bool(re.search(c["ua"], conn_ua.get(peer, "")))

            for r in recs:
                if r["kind"] == "tls" and not r["hello"]["psk"] and "error" not in r and mine(r):
                    key = json.dumps(normalize_hello(r["hello"]))
                    hellos[key] += 1
                    hello_kinds[key].update(conn_kinds[r["peer"]])
                elif r["kind"] == "h2_preface" and mine(r):
                    # the priority of the first HEADERS frame follows the kind of the first request
                    prefaces[json.dumps({"first_request": conn_kinds[r["peer"]][0], **h2_preface(r)})] += 1
                elif r["kind"] == "request" and r["proto"] in ("h2", "http/1.1", "h3"):
                    ua = next((v for k, v in r["headers"] if k.lower() == "user-agent"), "")
                    if not from_device(r.get("peer") or ""):
                        continue
                    if not re.search(c["ua"], ua):
                        continue
                    agents[ua] += 1
                    protocols[r["proto"]] += 1
                    dates.add(r["time"][:10])
                    headers = [_header(k, v) for k, v in r["headers"]]
                    kind = request_kind(r["method"], r["path"])
                    key = (r["proto"], r["method"], kind, tuple(k for k, _ in headers))
                    if key not in requests:
                        requests[key] = {"proto": r["proto"], "method": r["method"], "kind": kind,
                                         "path": _value(r["path"]), "body_len": r.get("body_len") or 0,
                                         "headers": headers, "count": 0}
                    requests[key]["count"] += 1
        if not protocols:
            raise SystemExit(f"{cid}: no requests in {c['logs']}")
        out["captures"][cid] = {
            "device": c["device"], "os": c["os"], "client": c["client"], "dates": sorted(dates),
            "logs": c["logs"], "user_agents": [ua for ua, _ in agents.most_common()],
            "requests_by_protocol": dict(sorted(protocols.items())),
            # "requests": the kinds of the requests sent over the connections of this hello
            "tls": [{"count": n, "requests": sorted(hello_kinds[h]), **json.loads(h)} for h, n in hellos.most_common()],
            "h2": [{"count": n, **json.loads(p)} for p, n in prefaces.most_common()],
            "requests": sorted(requests.values(), key=lambda q: (q["proto"], q["kind"], q["method"], q["path"])),
        }
    return out


def write_fixture(data: dict) -> None:
    # one request per line, so that a change reads as a diff
    lines = ["{", f'  "note": {json.dumps("generated by scripts/apple_reference.py from device_capture.py logs; do not edit")},',
             f'  "logs": {json.dumps(data["logs"], indent=None)},', '  "captures": {']
    caps = list(data["captures"].items())
    for i, (cid, c) in enumerate(caps):
        lines.append(f"    {json.dumps(cid)}: {{")
        items = [(k, v) for k, v in c.items() if k not in ("tls", "h2", "requests")]
        for k, v in items:
            lines.append(f"      {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)},")
        for k in ("tls", "h2", "requests"):
            body = ",\n".join("        " + json.dumps(x, ensure_ascii=False) for x in c[k])
            sep = "," if k != "requests" else ""
            lines.append(f'      "{k}": [\n{body}\n      ]{sep}' if c[k] else f'      "{k}": []{sep}')
        lines.append("    }" + ("," if i < len(caps) - 1 else ""))
    lines += ["  }", "}", ""]
    FIXTURE.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    json.loads(FIXTURE.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# what a profile sends, recorded by the same servers
# ---------------------------------------------------------------------------

# never passed, never compared by value: set by the client from the URL and body
URL_HEADERS = {":method", ":scheme", ":authority", ":path", "host", "connection", "content-length"}
# what a page passes for a request: where it comes from and what it carries
CONTEXT = {"referer", "cookie", "origin", "sec-fetch-site", "cache-control", "content-type"}
# and for a subresource, fetch() or XHR: what it asks for (a navigation is the default)
RESOURCE = {"accept", "sec-fetch-dest", "sec-fetch-mode"}


def _title(name: str) -> str:
    return "-".join(p.capitalize() for p in name.split("-"))


def replay(req: dict, mode: str, defaults: list[str] = ()) -> tuple[dict, bytes | None]:
    """The headers and body that reproduce a recorded request.

    "context": only what a page passes (CONTEXT, and RESOURCE for a subresource); the
    profile adds the rest, and every name, value and position is compared.
    "all": every recorded header, in reverse order and Title-Case, and None for each
    header of the profile's (`defaults`) that the recording lacks; the order is compared."""
    keep = (CONTEXT | (set() if req["kind"] == "navigation" else RESOURCE)) if mode == "context" else None
    headers: dict = {}
    names = set()
    for k, v in reversed(req["headers"]):
        k = k.lower()
        names.add(k)
        if k in URL_HEADERS or (keep is not None and k not in keep):
            continue
        headers[_title(k)] = v
    if mode == "all":
        for d in defaults:
            if d.lower() not in names and d.lower() not in URL_HEADERS:
                headers[_title(d.lower())] = None
    return headers, (b"x" * req["body_len"] if req["method"] == "POST" else None)


class Wire:
    """The servers of scripts/device_capture.py on 127.0.0.1 (HTTPS with h2 and
    http/1.1, HTTPS with http/1.1 only, HTTP/3), recording into memory what a profile
    sends, in the same form as the logs of the devices."""

    def __init__(self, directory: str):
        sys.path.insert(0, str(ROOT / "scripts"))
        import device_capture
        import h3_capture
        chain, key, _, _ = h3_capture.make_cert(directory)
        wire = self

        class MemLog(device_capture.Log):
            def __init__(self):
                self.lock = threading.Lock()
                self.count = 0

            def write(self, kind, peer, **data):
                peer = f"{peer[0]}:{peer[1]}" if peer else None
                with self.lock:
                    wire.records.append({"kind": kind, "peer": peer, **data})

            @staticmethod
            def say(msg):
                pass

        self.records: list[dict] = []
        log = MemLog()
        self.tcp = {"2": device_capture.TLSServer("127.0.0.1", 0, chain, key, log, alt_svc=False, idle=5.0),
                    "1.1": device_capture.TLSServer("127.0.0.1", 0, chain, key, log, alt_svc=False, idle=5.0,
                                                    alpn=("http/1.1",))}
        self.h3 = device_capture.H3Server("127.0.0.1", 0, chain, key, log, idle=10.0)
        self.ports = {v: s.sock.getsockname()[1] for v, s in self.tcp.items()}
        self.ports["3"] = self.h3.udp.getsockname()[1]

    def close(self) -> None:
        for s in self.tcp.values():
            try: s.sock.shutdown(socket.SHUT_RDWR)  # shutdown wakes accept() on Linux, where close() alone does not
            except OSError: pass
            s.sock.close()
        self.h3.close()

    def send(self, profile: str, http_version: str, requests: list[tuple[str, str, dict, bytes | None]]) -> dict:
        """Send `requests` (method, path, headers, body) over one new connection; what
        arrived: the ClientHello, the HTTP/2 preface and the requests, as
        apple_captures.json has them. http_version "auto": the HTTP/2 server, whichever
        protocol the profile offers."""
        import warnings

        import tamamo
        self.records.clear()
        base = f"https://localhost:{self.ports.get(http_version, self.ports['2'])}"
        want = {"2": "HTTP/2.0", "1.1": "HTTP/1.1", "3": "HTTP/3.0"}.get(http_version)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with tamamo.Session(client_identifier=profile, verify=False, timeout=10, http_version=http_version) as s:
                for method, path, headers, body in requests:
                    r = s.request(method, base + path, headers=headers, data=body)
                    if want and r.used_protocol != want:
                        raise AssertionError(f"{profile}: {r.used_protocol}, not {want}")
        got = [r for r in self.records if r["kind"] == "request"]
        if len(got) != len(requests):
            raise AssertionError(f"{profile}: {len(got)} of {len(requests)} requests arrived")
        return {"tls": [normalize_hello(r["hello"]) for r in self.records if r["kind"] == "tls"],
                "h2": [h2_preface(r) for r in self.records if r["kind"] == "h2_preface"],
                "requests": [[[k, _value(v)] for k, v in r["headers"]] for r in got]}

    def defaults(self, profile: str, http_version: str, method: str, headers: dict) -> list[str]:
        """The names of the headers the profile sends with these headers (no network)."""
        import tamamo
        with tamamo.Session(client_identifier=profile, verify=False, http_version=http_version) as s:
            r = s._core._request(method, "https://localhost/", _describe=True, headers=headers,
                                 data=b"x" if method == "POST" else None)
        return [k for k, _ in r.fingerprint["request_headers"]]


def _diff_fields(got: dict, want: dict, fields) -> list[str]:
    return [f for f in fields if got.get(f) != want.get(f)]


def _diff_request(got: list, want: list, mode: str, proto: str) -> list[str]:
    """What differs between a request the profile sent and the recorded one."""
    fold = (lambda k: k) if proto == "http/1.1" else str.lower
    g, w = [fold(k) for k, _ in got], [fold(k) for k, _ in want]
    out = [f"missing {k}" for k in w if k not in g] + [f"extra {k}" for k in g if k not in w]
    common = [k for k in g if k in w]
    if common != [k for k in w if k in g]:
        out.append("order")
    if mode == "context":
        gv, wv = dict((fold(k), v) for k, v in got), dict((fold(k), v) for k, v in want)
        for k in common:
            lk = k.lower()
            if lk in URL_HEADERS or lk == "user-agent":
                continue
            if gv[k] != wv[k]:
                out.append(f"value {k}")
    return out


class Comparison:
    """Compares what a profile sends with a recording, layer by layer: a list of
    differences, each "<capture>: <what>"."""

    def __init__(self, wire: Wire, captures: dict):
        self.wire, self.captures, self._sent = wire, captures, {}

    def _send(self, profile: str, version: str, requests: list) -> dict:
        key = (profile, version, json.dumps(requests, default=lambda b: b.hex() if isinstance(b, bytes) else b))
        if key not in self._sent:
            self._sent[key] = self.wire.send(profile, version, requests)
        return self._sent[key]

    def plain(self, profile: str, version: str = "auto") -> dict:
        """A navigation with nothing passed, on a new connection (over HTTP/2 if the
        profile offers it)."""
        return self._send(profile, version, [("GET", "/", {}, None)])

    def tls(self, profile: str, cid: str) -> list[str]:
        """The ClientHello of a page load (the recordings' ALPN h2, http/1.1), and, where
        recorded, the one to a server that took HTTP/1.1 only (ALPN http/1.1)."""
        hellos = self.captures[cid]["tls"]
        want = [h for h in hellos if h["alpn"] == ["h2", "http/1.1"] and "navigation" in h["requests"]]
        if not want:
            return [f"{cid}: no ClientHello of a page load"]
        got = self.plain(profile)["tls"][0]
        out = [f"{cid}: tls {f}" for f in min((_diff_fields(got, w, list(got)) for w in want), key=len)]
        want = [h for h in hellos if h["alpn"] == ["http/1.1"]]
        if want:
            got = self.plain(profile, "1.1")["tls"][0]
            out += [f"{cid}: http/1.1-only tls {f}" for f in min((_diff_fields(got, w, list(got)) for w in want), key=len)]
        return out

    def http2(self, profile: str, cid: str) -> list[str]:
        want = [p for p in self.captures[cid]["h2"] if p["first_request"] == "navigation"]
        if not want:
            return [f"{cid}: no HTTP/2 preface of a page load"]
        if not self.plain(profile)["h2"]:
            return [f"{cid}: h2 not offered"]
        got = self.plain(profile)["h2"][0]
        best = min((_diff_fields(got, w, ("akamai", "header_priority", "frames")) for w in want), key=len)
        return [f"{cid}: h2 {f}" for f in best]

    def user_agent(self, profile: str, cid: str) -> list[str]:
        """The User-Agent; of URLSession (cfnetwork_*), whose first token names the app,
        the CFNetwork and Darwin versions."""
        got = dict((k.lower(), v) for k, v in self.plain(profile)["requests"][0])["user-agent"]
        want = self.captures[cid]["user_agents"]
        if profile.startswith("cfnetwork_"):
            got, want = got.split(" ", 1)[-1], [w.split(" ", 1)[-1] for w in want]
        return [] if got in want else [f"{cid}: user-agent {got}"]

    def offers_h2(self, profile: str) -> bool:
        return bool(self.plain(profile)["h2"])

    def headers(self, profile: str, cid: str, proto: str) -> list[str]:
        """Every recorded request over `proto` (h2, http/1.1, h3), replayed twice."""
        version = {"h2": "2", "http/1.1": "1.1", "h3": "3"}[proto]
        reqs = [q for q in self.captures[cid]["requests"] if q["proto"] == proto]
        if not reqs:
            return [f"{cid}: no {proto} requests"]
        out = []
        for mode in ("context", "all"):
            plan = []
            for q in reqs:
                headers, body = replay(q, "context")
                if mode == "all":
                    defaults = self.wire.defaults(profile, version, q["method"], headers)
                    headers, body = replay(q, "all", defaults)
                plan.append((q["method"], q["path"], headers, body))
            sent = self._send(profile, version, plan)["requests"]
            for q, got in zip(reqs, sent):
                # a reload (Cache-Control) has an order of its own
                kind = q["kind"] + (" reload" if any(k.lower() == "cache-control" for k, _ in q["headers"]) else "")
                for d in _diff_request(got, q["headers"], mode, proto):
                    out.append(f"{cid}: {proto} {kind} {q['method']}"
                               f"{' (all headers passed)' if mode == 'all' else ''}: {d}")
        return sorted(set(out))


# ---------------------------------------------------------------------------
# docs/provenance.md
# ---------------------------------------------------------------------------

LAYERS = ["tls", "http2", "headers", "http1", "user_agent", "quic", "http3"]
LAYER_TITLES = {"tls": "TLS", "http2": "HTTP/2 preface", "headers": "Headers (HTTP/2)", "http1": "HTTP/1.1",
                "user_agent": "User-Agent", "quic": "QUIC", "http3": "HTTP/3"}
STATUS_MARK = {"recorded": "recorded", "same-stack": "same stack", "other-version": "other version",
               "unrecorded": "not recorded", "not-sent": "not sent"}


def load_provenance() -> dict:
    return tomllib.loads(PROVENANCE.read_text(encoding="utf-8"))


H3_PROFILES = ROOT / "native" / "h3profiles.json"


def load_h3() -> dict:
    """native/h3profiles.json: the HTTP/3 captures and which profile sends which."""
    return json.loads(H3_PROFILES.read_text(encoding="utf-8"))


def _cell(entry: dict, captures: dict, h3: dict) -> str:
    status = entry["status"]
    if status in ("unrecorded", "not-sent"):
        return STATUS_MARK[status]
    def clients(names: list[str]) -> list[str]:
        who: list[str] = []
        for n in names:
            c = captures[n]
            if f'{c["client"]}, {c["os"]}' not in who:
                who.append(f'{c["client"]}, {c["os"]}')
        return who

    who = clients(entry.get("captures", []))
    if entry.get("h3_capture"):
        src = h3["captures"][entry["h3_capture"]]["source"]
        cell = f'{STATUS_MARK[status]}: {src["clients"]}, {src["os"]} (`{entry["h3_capture"]}`)'
        return cell + (f'; requests compared with: {"; ".join(who)}' if who else "")
    cell = f'{STATUS_MARK[status]}: {"; ".join(who)}' if who else STATUS_MARK[status]
    other = clients(entry.get("other_captures", []))
    return cell + (f'; partly from another version: {"; ".join(other)}' if other else "")


def render_doc(prov: dict, ref: dict, h3: dict) -> str:
    caps = ref["captures"]
    out = ["# Where the Apple profiles come from", "",
           "<!-- generated by scripts/apple_reference.py --docs from tests/fixtures/apple_provenance.toml "
           "and tests/fixtures/apple_captures.json; do not edit -->", "",
           "Every layer of every Apple profile is either recorded from a real client or taken from somewhere "
           "else. This page lists which, for each profile and layer. `tests/test_apple_captures.py` runs each "
           "profile against the same capture server that recorded the clients and compares what it sends "
           "with the recordings listed here: a profile that sends one of these recorded requests otherwise "
           "than the recording fails the test, unless the difference is listed with its reason. Requests "
           "that were never recorded are not checked, and are listed as assumed.", "",
           "* **recorded**: recorded from this client and version.",
           "* **same stack**: recorded from another client that uses the same system network stack.",
           "* **other version**: recorded from another version of the client; the profile assumes this "
           "version sends the same.",
           "* **not recorded**: the model the profile came with (from tls-client), not compared with a "
           "recording.", "",
           "Layers: **TLS** is the TCP ClientHello. **HTTP/2 preface** is SETTINGS, WINDOW_UPDATE, the "
           "pseudo-header order, and the priority of the HEADERS frame. **Headers (HTTP/2)** is the header "
           "names, values, and order of every request recorded over HTTP/2. **HTTP/1.1** is the same over "
           "HTTP/1.1. **QUIC** and **HTTP/3** name the capture in `native/h3profiles.json` that the profile "
           "sends; `tests/test_h3_fingerprints.py` compares them byte for byte. For **HTTP/3**, every "
           "request recorded over HTTP/3 is also compared, as over HTTP/2.", ""]
    short = {"recorded": "rec", "same-stack": "stack", "other-version": "other", "unrecorded": "-",
             "not-sent": "n/a"}
    out += ["## Summary", "",
            "rec: recorded, stack: same stack, other: other version, -: not recorded, n/a: not sent. "
            "\\*: known differences from the recordings. +: partly recorded from another version. "
            "†: some requests are assumed, not recorded. Details per profile below.", "",
            "| Profile | " + " | ".join(LAYER_TITLES[x] for x in LAYERS) + " |",
            "| --- |" + " --- |" * len(LAYERS)]
    for name, p in prov["profiles"].items():
        out.append(f"| `{name}` | " + " | ".join(
            short[p[x]["status"]] + ("*" if p[x].get("differences") else "")
            + ("+" if p[x].get("other_captures") else "") + ("†" if p[x].get("guesses") else "")
            for x in LAYERS) + " |")
    out.append("")
    for family, title in (("ios", "Safari and Chrome on iOS, URLSession"), ("macos", "Safari on macOS"),
                          ("apps", "Apps and older profiles from tls-client")):
        rows = [(name, p) for name, p in prov["profiles"].items() if p["family"] == family]
        if not rows:
            continue
        out += [f"## {title}", ""]
        for name, p in rows:
            out += [f"### `{name}`", ""]
            if p.get("note"):
                out += [p["note"], ""]
            out += ["| Layer | Source | Note |", "| --- | --- | --- |"]
            for layer in LAYERS:
                e = p[layer]
                note = e.get("note", "").replace("|", "\\|")
                out.append(f"| {LAYER_TITLES[layer]} | {_cell(e, caps, h3)} | {note} |")
            diffs = [(layer, d) for layer in LAYERS for d in p[layer].get("differences", [])]
            if diffs:
                out += ["", "Known differences from the recordings:", ""]
                out += [f'* {LAYER_TITLES[layer]}: {d["why"]}' for layer, d in diffs]
            guesses = [(layer, g) for layer in LAYERS for g in p[layer].get("guesses", [])]
            if guesses:
                out += ["", "Assumed, not recorded:", ""]
                out += [f'* {LAYER_TITLES[layer]}: {g}' for layer, g in guesses]
            out.append("")
    out += ["## Recordings", "",
            "| Capture | Client | Device | OS | Recorded | Requests |", "| --- | --- | --- | --- | --- | --- |"]
    for cid, c in caps.items():
        reqs = ", ".join(f"{k} {v}" for k, v in c["requests_by_protocol"].items())
        out.append(f'| `{cid}` | {c["client"]} | {c["device"]} | {c["os"]} | {", ".join(c["dates"])} | {reqs} |')
    out.append("")
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--logs", default=str(DEFAULT_LOGS),
                    help="the directory of the device_capture.py logs (default: TAMAMO_CAPTURES or %(default)s)")
    ap.add_argument("--docs", action="store_true", help="only rewrite docs/provenance.md from the fixtures")
    a = ap.parse_args()
    if not a.docs:
        data = extract(Path(a.logs))
        write_fixture(data)
        for cid, c in data["captures"].items():
            print(f'{cid:30} tls {len(c["tls"])} h2 {len(c["h2"])} requests {len(c["requests"])} '
                  f'{c["requests_by_protocol"]}')
    if PROVENANCE.exists():
        ref = json.loads(FIXTURE.read_text(encoding="utf-8"))
        DOC.write_text(render_doc(load_provenance(), ref, load_h3()), encoding="utf-8", newline="\n")
        print(f"wrote {DOC}")
    else:
        print(f"no {PROVENANCE}: docs not written", file=sys.stderr)


if __name__ == "__main__":
    main()
