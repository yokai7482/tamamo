"""Record what stock Firefox and Chrome send on their first HTTPS connection and
build native/firefox_hellos.json and native/chrome_hellos.json, the TLS layer of the
firefox_* profiles and of the chrome_* profiles newer than the upstream ones.

  python scripts/browser_hellos.py capture [--browser firefox] 148.0 159.0 ... [--cache DIR] [--out DIR] [--repeat N]
  python scripts/browser_hellos.py capture --browser chrome 160 ... [--alpn http/1.1]
  python scripts/browser_hellos.py build CAPTURE_DIR [--browser chrome] [--merge] [--out FILE]

capture downloads release builds (Firefox from archive.mozilla.org, Chrome from Chrome
for Testing, the newest build of a milestone; Windows x64, 7-Zip, see h3_browsers.py)
and opens a local page in each with a fresh profile. The page's server records the
TLS ClientHello and the first request: the HTTP/2 preface (SETTINGS, WINDOW_UPDATE,
PRIORITY, HEADERS) and, with --alpn http/1.1, the HTTP/1.1 request head. Firefox
trusts the server's CA through an enterprise policy written next to the downloaded
executable and removed afterwards, Chrome (--headless=new) through
--ignore-certificate-errors-spki-list.

build keeps the first ClientHello of every version (with --merge, on top of the
captures already in the output file). The native adapter parses it with uTLS for each
handshake; what changes per connection (random, session ID, key shares, GREASE, the
GREASE ECH payload, Chrome's extension order) is generated anew.

Needs cryptography and hpack. Loopback only.
"""
from __future__ import annotations

import argparse
import datetime
import glob
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]

from h3_browsers import brave_build, chrome_build, edge_build, firefox_build, opera_build  # noqa: E402
from test_wire import parse_hello  # noqa: E402

HOST = "localhost"
PAGE = b"<!doctype html><title>capture</title>ok"
# a fresh profile that stays quiet: no update checks, telemetry, DNS over HTTPS,
# captive portal or speculative connections reach the network or the server
PREFS = {
    "network.dns.disableIPv6": True, "network.proxy.type": 0, "network.trr.mode": 5,
    "browser.shell.checkDefaultBrowser": False, "browser.startup.homepage_override.mstone": "ignore",
    "datareporting.policy.dataSubmissionEnabled": False, "toolkit.telemetry.reportingpolicy.firstRun": False,
    "app.update.enabled": False, "app.update.auto": False, "app.normandy.enabled": False,
    "browser.newtabpage.enabled": False, "browser.startup.page": 0,
    "browser.safebrowsing.malware.enabled": False, "browser.safebrowsing.phishing.enabled": False,
    "network.captive-portal-service.enabled": False, "network.connectivity-service.enabled": False,
    "extensions.update.enabled": False, "browser.aboutwelcome.enabled": False,
    "security.enterprise_roots.enabled": False, "network.http.speculative-parallel-limit": 0,
}

# tamamo profile -> (captured version, base profile for HTTP/2 and HTTP/3, PSK variant)
PROFILES: dict[str, tuple[str, str | None, bool]] = {
    **{f"firefox_{v}": (f"{v}.0", None, False)
       for v in (102, 104, 105, 106, 108, 110, 117, 120, 123, 132, 133, 135, 147, 148)},
    "firefox_146_PSK": ("146.0", None, True),
    "firefox_147_PSK": ("147.0", None, True),
    "firefox_159": ("159.0", "firefox_148", False),
    "firefox_161": ("161.0.1", "firefox_148", False),
}

# Chrome milestones after the upstream profiles (the newest is chrome_152): tamamo
# profile -> (captured Chrome for Testing version, base profile for HTTP/2, PSK variant).
# scripts/browser_update.py adds releases to native/*_hellos.json directly; build
# --merge keeps them.
CHROME_PROFILES: dict[str, tuple[str, str | None, bool]] = {}

# the other Chromium browsers (one installed Edge, Brave and Opera release builds):
# their captures go to chrome_hellos.json as <browser>_<version>
OTHER_CHROMIUM = {"edge": edge_build, "brave": brave_build, "opera": opera_build}

# NSS picks the AEAD of a GREASE ECH extension at random from these (HKDF-SHA256 with
# AES-128-GCM or ChaCha20-Poly1305); one capture shows one of them
ECH_AEADS = [0x0001, 0x0003]


# ---------------------------------------------------------------------------
# capture
# ---------------------------------------------------------------------------

def make_cert(directory: str) -> tuple[str, str, str]:
    """A CA and a leaf for localhost. The key identifiers (SKI on both, AKI on the
    leaf) are what Python's ssl module in strict mode (VERIFY_X509_STRICT, the default
    since 3.13) requires to trust the CA."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    now = datetime.datetime.now(datetime.timezone.utc)
    day = datetime.timedelta(days=1)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "capture CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - day).not_valid_after(now + day)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    ca_ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - day).not_valid_after(now + day)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    chain, keyf, caf = (os.path.join(directory, n) for n in ("chain.pem", "key.pem", "ca.pem"))
    Path(chain).write_bytes(leaf.public_bytes(pem) + ca.public_bytes(pem))
    Path(caf).write_bytes(ca.public_bytes(pem))
    Path(keyf).write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return chain, keyf, caf


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("client closed")
        buf += chunk
    return buf


def _h2_frames(raw: bytes) -> list[tuple[int, int, int, bytes]]:
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    if not raw.startswith(preface):
        return []
    p, frames = len(preface), []
    while p + 9 <= len(raw):
        n = int.from_bytes(raw[p:p + 3], "big")
        if p + 9 + n > len(raw):
            break
        frames.append((raw[p + 3], raw[p + 4], int.from_bytes(raw[p + 5:p + 9], "big") & 0x7FFFFFFF,
                       raw[p + 9:p + 9 + n]))
        p += 9 + n
    return frames


class Server:
    """A TLS server on 127.0.0.1 that records each ClientHello as it arrives (the
    record before the TLS stack sees it), finishes the handshake and records the
    first request."""

    def __init__(self, alpn: str):
        self.dir = tempfile.mkdtemp(prefix="ffhello")
        chain, key, self.ca = make_cert(self.dir)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(chain, key)
        self.ctx.set_alpn_protocols([alpn])
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.hellos: list[bytes] = []
        self.requests: list[dict] = []
        self.done = threading.Event()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(10)
            head = _recv_exact(conn, 5)
            record = head + _recv_exact(conn, int.from_bytes(head[3:5], "big"))
            self.hellos.append(record)
            inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
            tls = self.ctx.wrap_bio(inc, out, server_side=True)
            inc.write(record)
            raw = self._pump(conn, tls, inc, out, handshake=True)
            alpn = tls.selected_alpn_protocol()
            deadline = time.time() + 5
            while time.time() < deadline:
                if alpn == "h2" and any(t == 1 for t, _, _, _ in _h2_frames(raw)):
                    break
                if alpn != "h2" and b"\r\n\r\n" in raw:
                    break
                raw += self._pump(conn, tls, inc, out)
            self.requests.append({"alpn": alpn, "data": raw})
            if alpn == "h2":
                import hpack
                block = hpack.Encoder().encode([(":status", "200"), ("content-type", "text/html"),
                                                ("content-length", str(len(PAGE)))])
                reply = (len(block).to_bytes(3, "big") + bytes([1, 4]) + (1).to_bytes(4, "big") + block
                         + len(PAGE).to_bytes(3, "big") + bytes([0, 1]) + (1).to_bytes(4, "big") + PAGE
                         + bytes([0, 0, 8, 7, 0, 0, 0, 0, 0]) + (1).to_bytes(4, "big") + bytes(4))  # GOAWAY
            else:
                reply = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n"
                         b"Content-Length: " + str(len(PAGE)).encode() + b"\r\n\r\n" + PAGE)
            tls.write(reply)
            conn.sendall(out.read())
            time.sleep(0.3)
            self.done.set()
        except Exception as exc:  # noqa: BLE001
            self.requests.append({"error": repr(exc)})
        finally:
            conn.close()

    @staticmethod
    def _pump(conn, tls, inc, out, handshake: bool = False) -> bytes:
        while True:
            try:
                if handshake:
                    tls.do_handshake()
                    handshake = False
                    if out.pending:
                        conn.sendall(out.read())
                    if tls.selected_alpn_protocol() == "h2":  # our SETTINGS, so the client goes on
                        tls.write(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
                        conn.sendall(out.read())
                got = tls.read(65536)
                if out.pending:
                    conn.sendall(out.read())
                return got
            except ssl.SSLWantReadError:
                if out.pending:
                    conn.sendall(out.read())
                chunk = conn.recv(65536)
                if not chunk:
                    raise EOFError("client closed") from None
                inc.write(chunk)

    def close(self) -> None:
        self.sock.close()
        shutil.rmtree(self.dir, ignore_errors=True)


def summarize_h2(frames: list[tuple[int, int, int, bytes]]) -> dict:
    """The Akamai HTTP/2 fingerprint, the HEADERS priority and the header list. As the
    Akamai paper defines it: "00" for a missing WINDOW_UPDATE, "0" for missing PRIORITY."""
    import hpack
    settings, flow, priority = [], "00", []
    for kind, flags, stream, payload in frames:
        if kind == 4 and not flags & 1:
            settings += [f"{int.from_bytes(payload[i:i + 2], 'big')}:{int.from_bytes(payload[i + 2:i + 6], 'big')}"
                         for i in range(0, len(payload), 6)]
        elif kind == 8 and stream == 0:
            flow = int.from_bytes(payload[:4], "big")
        elif kind == 2:
            dep = int.from_bytes(payload[:4], "big")
            priority.append(f"{stream}:{dep >> 31}:{dep & 0x7FFFFFFF}:{payload[4] + 1}")
        elif kind == 1:
            p = 0
            if flags & 0x8:
                payload, p = payload[:len(payload) - payload[0]], 1
            header_priority = None
            if flags & 0x20:
                dep = int.from_bytes(payload[p:p + 4], "big")
                header_priority = f"{dep >> 31}:{dep & 0x7FFFFFFF}:{payload[p + 4] + 1}"
                p += 5
            headers = hpack.Decoder().decode(payload[p:])
            letters = {":method": "m", ":authority": "a", ":scheme": "s", ":path": "p"}
            pseudo = ",".join(letters[k] for k, _ in headers if k in letters)
            return {"akamai": f"{';'.join(settings)}|{flow}|{','.join(priority) or '0'}|{pseudo}",
                    "header_priority": header_priority, "headers": [list(h) for h in headers]}
    return {"error": "no HEADERS frame"}


def _spki(chain: str) -> str:
    """base64 SHA-256 of the leaf's public key, for --ignore-certificate-errors-spki-list."""
    import base64
    import hashlib
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    leaf = x509.load_pem_x509_certificates(Path(chain).read_bytes())[0]
    der = leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(der).digest()).decode()


def _kill(proc: subprocess.Popen) -> None:
    # the browser's own process tree only
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
    else:
        proc.kill()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        pass


def capture_chrome(exe: Path, alpn: str = "h2", timeout: float = 40) -> dict:
    """Open a local page in a fresh profile of a downloaded Chrome build."""
    server = Server(alpn)
    profile = tempfile.mkdtemp(prefix="chprofile")
    args = [str(exe), f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check",
            "--disable-extensions", "--disable-background-networking", "--disable-sync",
            "--disable-component-update", "--disable-features=OptimizationHints,MediaRouter",
            f"--ignore-certificate-errors-spki-list={_spki(os.path.join(server.dir, 'chain.pem'))}",
            "--disable-field-trial-config", "--disable-gpu", "--headless=new", f"https://{HOST}:{server.port}/"]
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        server.done.wait(timeout)
        time.sleep(1.5)
    finally:
        _kill(proc)
        shutil.rmtree(profile, ignore_errors=True)
        server.close()
    return _result(server)


def capture(exe: Path, alpn: str = "h2", timeout: float = 40) -> dict:
    """Open a local page in a fresh profile of a downloaded Firefox build."""
    server = Server(alpn)
    profile = tempfile.mkdtemp(prefix="ffprofile")
    Path(profile, "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n"
                                                for k, v in PREFS.items()), encoding="utf-8")
    policies = exe.parent / "distribution"
    policies.mkdir(exist_ok=True)
    (policies / "policies.json").write_text(json.dumps({"policies": {
        "Certificates": {"Install": [server.ca]}, "DisableAppUpdate": True, "DisableTelemetry": True,
        "DontCheckDefaultBrowser": True}}), encoding="utf-8")
    proc = subprocess.Popen([str(exe), "-no-remote", "-profile", profile, "-headless", f"https://{HOST}:{server.port}/"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        server.done.wait(timeout)
        time.sleep(1.5)
    finally:
        _kill(proc)
        shutil.rmtree(profile, ignore_errors=True)
        shutil.rmtree(policies, ignore_errors=True)
        server.close()
    return _result(server)


def _result(server: Server) -> dict:
    result: dict = {"ok": bool(server.hellos) and any("data" in r for r in server.requests),
                    "hellos": [record.hex() for record in server.hellos], "requests": []}
    for item in server.requests:
        if "error" in item:
            result["requests"].append(item)
        elif item["alpn"] == "h2":
            result["requests"].append({"alpn": "h2"} | summarize_h2(_h2_frames(item["data"])))
        else:
            head = item["data"].split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
            result["requests"].append({"alpn": item["alpn"], "request_line": head[0],
                                       "headers": [line.split(": ", 1) for line in head[1:]]})
    return result


# ---------------------------------------------------------------------------
# build
# ---------------------------------------------------------------------------

def _ech_aead(hello: dict) -> int | None:
    data = hello["exts"].get(0xFE0D)
    return int.from_bytes(data[3:5], "big") if data else None  # type, KDF, AEAD, ...


def _without_ech(hello: dict) -> tuple:
    """Ciphers and extension order, leaving out GREASE ECH and the padding that
    depends on it."""
    return tuple(hello["ciphers"]), tuple(e for e in hello["order"] if e not in (0xFE0D, 21))


def capture_path(path: str) -> str:
    """The directory of a capture run relative to the capture directory: what follows
    its last "captures" component (gh-android-20261210/captures-android-34)."""
    parts = Path(path).as_posix().split("/")
    if "captures" in parts:
        parts = parts[len(parts) - parts[::-1].index("captures"):]
    return "/".join(parts)


def _build_info(build: dict) -> dict:
    return build | {"capture": capture_path(build["capture"])} if "capture" in build else build


def build_capture(caps: list[dict], version: str, browser: str = "firefox") -> dict:
    """The first ClientHello of a version, checked against the other captures."""
    first = [bytes.fromhex(c["hellos"][0]) for c in caps if c.get("ok")]
    if not first:
        raise SystemExit(f"{version}: no usable capture")
    parsed = [parse_hello(r) for r in first]
    note = None
    if browser == "chrome":
        # Chrome shuffles the extensions and draws GREASE, key shares and the GREASE ECH
        # payload per connection; the rest (JA4, the trust anchors) must not change
        if len({h["ja4"] for h in parsed}) != 1:
            raise SystemExit(f"{version}: the first ClientHello differs between captures: "
                             f"{sorted({h['ja4'] for h in parsed})}")
        for ext in (0xCA34, 0x0010, 0x001B, 0x44CD):
            if len({h["exts"].get(ext) for h in parsed}) != 1:
                raise SystemExit(f"{version}: extension {ext:#06x} differs between captures")
    elif len({h["ja4"] for h in parsed}) != 1:
        # Firefox 104 and 105 send GREASE ECH on some first connections and not on
        # others (never on the connections that follow): keep a hello without it,
        # the one these versions send most
        bare = [(r, h) for r, h in zip(first, parsed) if _ech_aead(h) is None]
        if not bare or len({_without_ech(h) for h in parsed}) != 1:
            raise SystemExit(f"{version}: the first ClientHello differs between captures: "
                             f"{sorted({h['ja4'] for h in parsed})}")
        first, parsed = [r for r, _ in bare], [h for _, h in bare]
        note = "GREASE ECH on some first connections only; this hello has none"
    aeads = {a for h in parsed if (a := _ech_aead(h)) is not None}
    if browser == "firefox" and not aeads <= set(ECH_AEADS):
        raise SystemExit(f"{version}: unexpected GREASE ECH AEADs {sorted(aeads)}")
    h2 = next((r for c in caps for r in c.get("requests", []) if r.get("alpn") == "h2" and "akamai" in r), None)
    out = {
        "client_hello": first[0].hex(),
        "ech_aeads": (ECH_AEADS if aeads else []) if browser == "firefox" else sorted(aeads),
        "ja3": parsed[0]["ja3"],
        "ja4": parsed[0]["ja4"],
        "build": _build_info(caps[0]["build"]),
        "captured": caps[0]["captured"],
    }
    if h2:
        out["akamai"] = h2["akamai"]
        out["header_priority"] = h2["header_priority"]
    if note:
        out["note"] = note
    return out


def build(directory: str, browser: str = "firefox", merge: dict | None = None) -> dict:
    """The hellos file from the captures in directory; with merge (the current file),
    the captures of versions not in directory are kept."""
    groups: dict[str, list[dict]] = {}
    for f in sorted(glob.glob(str(Path(directory) / f"{browser}_*.json"))):
        cap = json.loads(Path(f).read_text(encoding="utf-8"))
        if cap.get("alpn", "h2") != "h2":
            continue
        version = re.sub(r"_\d+$", "", Path(f).stem).removeprefix(f"{browser}_")
        groups.setdefault(version, []).append(cap)
    captures = {v: c | {"build": _build_info(c["build"])} if "build" in c else c
                for v, c in (merge or {}).get("captures", {}).items()}
    captures.update({v: build_capture(caps, v, browser) for v, caps in sorted(groups.items())})
    captures = dict(sorted(captures.items()))
    profiles, missing = dict((merge or {}).get("profiles", {})), []
    for name, (version, base, psk) in sorted((PROFILES if browser == "firefox" else CHROME_PROFILES).items()):
        if version not in captures:
            missing.append(name)
            continue
        entry: dict = {"capture": version}
        if base:
            entry["base"] = base
        if psk:
            entry["psk"] = True
        profiles[name] = entry
    if missing:
        print(f"no capture for: {', '.join(missing)}", file=sys.stderr)
    return {"format": f"tamamo.{browser}-hellos", "version": 1, "captures": captures, "profiles": profiles}


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="command", required=True)
    c = sub.add_parser("capture")
    c.add_argument("versions", nargs="+", help="Firefox versions (148.0) or Chrome milestones (160)")
    c.add_argument("--browser", default="firefox", choices=["firefox", "chrome", "edge", "brave", "opera"])
    c.add_argument("--cache", default=os.environ.get("TAMAMO_BROWSER_CACHE", "browsers"))
    c.add_argument("--out", default="captures")
    c.add_argument("--repeat", type=int, default=2)
    c.add_argument("--alpn", default="h2", choices=["h2", "http/1.1"])
    b = sub.add_parser("build")
    b.add_argument("captures")
    b.add_argument("--browser", default="firefox", choices=["firefox", "chrome"])
    b.add_argument("--merge", action="store_true", help="keep the captures already in the output file")
    b.add_argument("--out")
    args = ap.parse_args()
    if args.command == "build":
        args.out = args.out or str(ROOT / "native" / f"{args.browser}_hellos.json")
        current = json.loads(Path(args.out).read_text(encoding="utf-8")) if args.merge and Path(args.out).exists() else None
        data = build(args.captures, args.browser, current)
        Path(args.out).write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(f"{args.out}: {len(data['captures'])} captures, {len(data['profiles'])} profiles")
        return
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    for version in args.versions:
        if args.browser == "chrome":
            exe, build_info = chrome_build(int(version), Path(args.cache))
            version, run = build_info["version"], capture_chrome
        elif args.browser in OTHER_CHROMIUM:
            exe, build_info = OTHER_CHROMIUM[args.browser](version, Path(args.cache))
            version, run = build_info["version"], capture_chrome
        else:
            (exe, build_info), run = firefox_build(version, Path(args.cache)), capture
        for i in range(args.repeat):
            cap = run(exe, args.alpn) | {"alpn": args.alpn, "build": build_info, "captured": today}
            tag = "_h1" if args.alpn != "h2" else ""
            path = out / f"{args.browser}_{version}{tag}_{i}.json"
            path.write_text(json.dumps(cap, indent=1) + "\n", encoding="utf-8")
            ja4 = parse_hello(bytes.fromhex(cap["hellos"][0]))["ja4"] if cap["hellos"] else "-"
            print(f"{path.name}: ok={cap['ok']} ja4={ja4}", flush=True)


if __name__ == "__main__":
    main()
