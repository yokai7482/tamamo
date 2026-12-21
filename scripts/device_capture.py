"""Record what a real device sends: run a capture server on the local network and
open it on the phone (Safari, Chrome on iOS, a Shortcuts "Get Contents of URL"
action, Chrome on Android, ...).

  python scripts/device_capture.py serve --ip <PC address> [--out DIR] [--state DIR]
  python scripts/device_capture.py summary FILE.jsonl

serve listens on three ports of the given address:
  HTTP_PORT  (TCP)  a plain page with the CA certificate and the links to start
  TLS_PORT   (TCP)  HTTPS with ALPN h2 and http/1.1: the raw ClientHello, the
                    HTTP/2 preface (SETTINGS, WINDOW_UPDATE, PRIORITY, the first
                    HEADERS) and every request's header list in wire order
  TLS_PORT   (UDP)  HTTP/3 (answers carry Alt-Svc): QUIC Initial layout, the
                    ClientHello, transport parameters, HTTP/3 SETTINGS, headers

The page loads a stylesheet, an image, a script, a fetch() and an XHR, and links
to a second page, so navigation and subresource header sets are both recorded.

/auto runs without taps (for a simulator: `simctl openurl` it): it walks every
origin in turn (with --extra-ports also AUX_H2_PORT, HTTPS with h2 only and no
Alt-Svc, and AUX_H1_PORT, HTTPS with http/1.1 only) and on each one records a
plain navigation, a navigation with a cookie and a Referer, a form POST, a reload
and the subresources, then ends at /auto/done.

Every event goes to OUT/capture-<time>.jsonl; the time in the name and the times in
the log are UTC. OUT defaults to TAMAMO_CAPTURES, or captures in the current
directory. The CA (name-constrained to the given address and its sslip.io name,
valid 14 days) is kept in --state (default capture-ca) so the phone has to trust it
once; delete it on the phone afterwards.

Needs aioquic, h2, hpack and cryptography. Windows Firewall must allow inbound
TCP HTTP_PORT, TLS_PORT and UDP TLS_PORT.
"""
from __future__ import annotations

import argparse
import asyncio
import datetime
import ipaddress
import json
import os
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from h3_capture import (H3_ALPN, H3Connection, HeadersReceived, QuicConfiguration,  # noqa: E402
                        QuicConnectionProtocol, QuicServer, Recorder, StreamDataReceived, _stop_loop,
                        _varint, parse_client_hello)
from browser_hellos import _h2_frames, summarize_h2  # noqa: E402

HTTP_PORT, TLS_PORT = 8080, 8443
AUX_H2_PORT, AUX_H1_PORT = 9443, 9444
AUTO_ORIGINS: list[str] = []  # set by main(): the origins /auto walks, in order


# ---------------------------------------------------------------------------
# certificates
# ---------------------------------------------------------------------------

def private_dir(state: Path) -> None:
    """Create STATE for the CA key, readable by this user only; on POSIX, refuse a
    directory of another user or one that others can write to (a planted CA). On
    Windows the permissions are not checked: Python 3.13 and later give a new
    directory an ACL for the user, SYSTEM and administrators only, but one that
    existed keeps its own, often inherited from the drive (Authenticated Users: Modify)."""
    existed = state.is_dir()
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        st = state.stat()
        if st.st_uid != os.getuid():
            sys.exit(f"{state} belongs to another user; pass --state with a directory of your own")
        if st.st_mode & 0o022:
            sys.exit(f"{state} can be written by other users; chmod 700 it or pass another --state")
        state.chmod(0o700)
    elif existed or sys.version_info < (3, 13):
        print(f"warning: the permissions of {state} are not checked on Windows. It holds the CA key: "
              f"if other users can read or change it, limit it to your account, in cmd with "
              f'icacls "{state}" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"', file=sys.stderr)


def write_private(path: Path, data: bytes) -> None:
    """Write a key file that only this user can read."""
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def ensure_ca(state: Path, ip: str, names: list[str]):
    """The capture CA, kept in STATE and reused while it is valid and limited to exactly
    IP and NAMES. Its name constraints limit it to them, so the phone trusts nothing else."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    private_dir(state)
    ca_pem, ca_key_pem = state / "ca.pem", state / "ca.key"
    permitted = [x509.IPAddress(ipaddress.ip_network(f"{ip}/32"))] + [x509.DNSName(n) for n in names]
    now = datetime.datetime.now(datetime.timezone.utc)
    if ca_pem.exists() and ca_key_pem.exists():
        ca = x509.load_pem_x509_certificate(ca_pem.read_bytes())
        try:
            constraints = ca.extensions.get_extension_for_class(x509.NameConstraints).value
        except x509.ExtensionNotFound:
            constraints = None
        have = (constraints.permitted_subtrees or []) if constraints else []
        exact = (constraints is not None and not constraints.excluded_subtrees
                 and len(have) == len(permitted) and all(n in have for n in permitted))
        if ca.not_valid_after_utc > now + datetime.timedelta(days=1) and exact:
            return ca, serialization.load_pem_private_key(ca_key_pem.read_bytes(), None)
        stamp = f"{ca.not_valid_before_utc:%Y%m%d-%H%M%S}-{ca.serial_number & 0xffffffff:08x}"
        ca_pem.rename(state / f"ca-{stamp}.pem")
        ca_key_pem.rename(state / f"ca-{stamp}.key")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"tamamo capture {ip} {now:%m-%d %H:%M}")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=14))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=None), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
          .sign(key, hashes.SHA256()))
    ca_pem.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    write_private(ca_key_pem, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
    return ca, key


def make_leaf(state: Path, ca, ca_key, ip: str, names: list[str]) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    now = datetime.datetime.now(datetime.timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    san = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(ip))]
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    chain, keyf = state / "leaf-chain.pem", state / "leaf.key"
    chain.write_bytes(leaf.public_bytes(pem) + ca.public_bytes(pem))
    write_private(keyf, key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(chain), str(keyf)


# ---------------------------------------------------------------------------
# mDNS: answer NAME.local with the capture address, so the phone connects by
# name and sends SNI (routers often drop public DNS answers that point into the
# local network, which rules out sslip.io)
# ---------------------------------------------------------------------------

class MDNSResponder:
    GROUP, PORT = "224.0.0.251", 5353

    def __init__(self, name: str, ip: str, log: "Log"):
        self.name, self.ip, self.log = name.rstrip(".").lower(), ip, log
        self.labels = self._encode(self.name)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", self.PORT))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                     socket.inet_aton(self.GROUP) + socket.inet_aton(ip))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        self.sock = s
        threading.Thread(target=self._run, daemon=True).start()
        for _ in range(2):  # announce
            s.sendto(self._answer(0, None), (self.GROUP, self.PORT))

    @staticmethod
    def _encode(name: str) -> bytes:
        return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"

    @staticmethod
    def _read_name(data: bytes, p: int) -> tuple[str, int]:
        labels, end, hops = [], None, 0
        while True:
            n = data[p]
            if n & 0xC0 == 0xC0:
                if end is None:
                    end = p + 2
                p = ((n & 0x3F) << 8) | data[p + 1]
                hops += 1
                if hops > 20:
                    raise ValueError("loop")
                continue
            if n == 0:
                return ".".join(labels).lower(), (end if end is not None else p + 1)
            labels.append(data[p + 1:p + 1 + n].decode(errors="replace"))
            p += 1 + n

    def _answer(self, qid: int, question: bytes | None) -> bytes:
        a = self.labels + (1).to_bytes(2, "big") + (0x8001).to_bytes(2, "big") + (120).to_bytes(4, "big") \
            + (4).to_bytes(2, "big") + socket.inet_aton(self.ip)
        # NSEC: there is an A record and nothing else (no AAAA to wait for)
        nsec_rdata = self.labels + bytes([0, 1, 0x40])
        nsec = self.labels + (47).to_bytes(2, "big") + (0x8001).to_bytes(2, "big") + (120).to_bytes(4, "big") \
            + len(nsec_rdata).to_bytes(2, "big") + nsec_rdata
        head = qid.to_bytes(2, "big") + (0x8400).to_bytes(2, "big") + (1 if question else 0).to_bytes(2, "big") \
            + (1).to_bytes(2, "big") + (0).to_bytes(2, "big") + (1).to_bytes(2, "big")
        return head + (question or b"") + a + nsec

    def _run(self):
        while True:
            try:
                data, src = self.sock.recvfrom(9000)
                if len(data) < 12 or data[2] & 0x80:
                    continue  # a response
                qd = int.from_bytes(data[4:6], "big")
                p, hit, unicast = 12, None, False
                for _ in range(qd):
                    start = p
                    name, p = self._read_name(data, p)
                    qtype, qclass = int.from_bytes(data[p:p + 2], "big"), int.from_bytes(data[p + 2:p + 4], "big")
                    p += 4
                    if name == self.name and qtype in (1, 28, 255):
                        hit = self.labels + qtype.to_bytes(2, "big") + (1).to_bytes(2, "big")
                        unicast = unicast or bool(qclass & 0x8000)
                        self.log.say(f"mDNS {src[0]} asks {name} type {qtype}")
                if hit is None:
                    continue
                if src[1] != self.PORT:  # legacy unicast query: answer it directly
                    self.sock.sendto(self._answer(int.from_bytes(data[:2], "big"), hit), src)
                elif unicast:
                    self.sock.sendto(self._answer(0, None), src)
                else:
                    self.sock.sendto(self._answer(0, None), (self.GROUP, self.PORT))
            except OSError:
                return
            except Exception as exc:  # noqa: BLE001
                self.log.say(f"mDNS error: {exc!r}")


# ---------------------------------------------------------------------------
# content
# ---------------------------------------------------------------------------

PIXEL = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010806000000"
                      "1f15c4890000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082")
PAGE = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>capture</title><link rel=stylesheet href="/style.css"></head><body>
<h3>{title}</h3><p id=me>…</p><img src="/pixel.png" width=1 height=1>
<p><a href="/page2">→ page 2 (tap)</a> · <a href="/">↻ page 1</a></p>
<p style="font-size:13px;color:#666">Pull down to reload once or twice: the reload may switch to HTTP/3.</p>
<script src="/app.js"></script></body></html>"""
APP_JS = """
fetch('/api/fetch', {method: 'POST', headers: {'content-type': 'application/json'}, body: '{"a":1}'})
  .then(r => r.json()).then(j => {
    document.getElementById('me').textContent = j.proto + ' · ' + j.ja4 + ' · ' + j.ua;
  }).catch(e => { document.getElementById('me').textContent = 'fetch failed: ' + e; });
const x = new XMLHttpRequest(); x.open('GET', '/api/xhr?t=' + Date.now()); x.send();
"""
LANDING = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>tamamo capture</title></head>
<body style="font-family:-apple-system,sans-serif;font-size:18px;line-height:1.5">
<h3>tamamo capture</h3>
<ol>
<li><a href="/ca.cer">Download the certificate</a>, then Settings → Profile Downloaded → Install,
then Settings → General → About → Certificate Trust Settings → turn on “{ca_name}”.</li>
<li><a href="https://{host}:{tls}/">Start</a> (if it does not open: <a href="https://{ip}:{tls}/">start by IP</a>).</li>
<li>Shortcuts: “Get Contents of URL” with <code>https://{host}:{tls}/urlsession</code>.</li>
</ol></body></html>"""


AUTO_PAGE = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>auto {run}/{step}</title><link rel=stylesheet href="/style.css"></head><body>
<p>auto {run}/{step}</p><img src="/pixel.png" width=1 height=1>
<form id=f method=post action="/auto/{run}/4"><input name=a value=1><input name=b value="x y"></form>
<script src="/app.js"></script>
<script>
const run = {run}, step = {step}, origins = {origins};
document.cookie = "tc=" + run + "; path=/; max-age=600";
setTimeout(() => {{
  if (step === 1) location.href = "/auto/" + run + "/2";
  else if (step === 2) location.href = "/auto/" + run + "/3";
  else if (step === 3) document.getElementById("f").submit();
  else if (step === 4) location.href = "/auto/" + run + "/5";
  else if (step === 5 && !sessionStorage.getItem("r" + run)) {{
    sessionStorage.setItem("r" + run, "1"); location.reload();
  }} else if (run + 1 < origins.length) location.href = origins[run + 1] + "/auto/" + (run + 1) + "/1";
  else location.href = origins[0] + "/auto/done";
}}, 1200);
</script></body></html>"""


def respond(path: str, method: str, info: dict) -> tuple[int, str, bytes]:
    p = path.split("?", 1)[0]
    if p == "/auto":  # start on the first origin
        first = json.dumps((AUTO_ORIGINS or [""])[0] + "/auto/0/1")
        return 200, "text/html; charset=utf-8", f"<!doctype html><script>location.replace({first})</script>".encode()
    if p.startswith("/auto/") and p != "/auto/done":
        try:
            run, step = (int(x) for x in p.split("/")[2:4])
        except ValueError:
            return 404, "text/plain", b"not found"
        origins = AUTO_ORIGINS or [""]
        return 200, "text/html; charset=utf-8", AUTO_PAGE.format(
            run=run, step=step, origins=json.dumps(origins)).encode()
    if p == "/auto/done":
        return 200, "text/html; charset=utf-8", b"<!doctype html><title>done</title><p>done</p>"
    if p in ("/", "/page2"):
        return 200, "text/html; charset=utf-8", PAGE.format(title="page 2" if p == "/page2" else "page 1").encode()
    if p == "/style.css":
        return 200, "text/css", b"body{font-family:-apple-system,sans-serif;font-size:17px}"
    if p == "/app.js":
        return 200, "text/javascript", APP_JS.encode()
    if p == "/pixel.png":
        return 200, "image/png", PIXEL
    if p.startswith("/api/") or p == "/urlsession":
        return 200, "application/json", json.dumps(info).encode()
    return 404, "text/plain", b"not found"


# ---------------------------------------------------------------------------
# recording
# ---------------------------------------------------------------------------

class Log:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        self.count = 0

    def write(self, kind: str, peer, **data) -> None:
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)  # UTC
        rec = {"time": now.isoformat(timespec="milliseconds"), "kind": kind,
               "peer": f"{peer[0]}:{peer[1]}" if peer else None, **data}
        with self.lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self.count += 1

    @staticmethod
    def say(msg: str) -> None:
        print(time.strftime("%H:%M:%S"), msg, flush=True)


def _ua(headers) -> str:
    for k, v in headers:
        if k.lower() == "user-agent":
            return v
    return ""


# ---------------------------------------------------------------------------
# TCP: HTTPS (h2 and http/1.1) and plain HTTP
# ---------------------------------------------------------------------------

# peer address -> time of its last QUIC ClientHello (see TLSServer.after_quic)
QUIC_HELLOS: dict[str, float] = {}


class TLSServer:
    # hold back the TLS handshake of a client that sent a QUIC ClientHello this many
    # seconds ago, so that HTTP/3 wins its race with TCP (Safari 18 in the Simulator
    # opens both and, on a slow machine, keeps TCP)
    after_quic = 0.0

    def __init__(self, ip: str, port: int, chain: str, key: str, log: Log, alt_svc: bool = True,
                 idle: float = 4.0, alpn: tuple[str, ...] = ("h2", "http/1.1")):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(chain, key)
        self.ctx.set_alpn_protocols(list(alpn))
        self.log, self.port, self.alt, self.idle = log, port, alt_svc, idle
        self.sock = socket.create_server((ip, port), backlog=64)
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, peer = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn, peer), daemon=True).start()

    @staticmethod
    def _read_hello(conn) -> tuple[bytes, bytes]:
        """The TLS records up to the end of the ClientHello (raw), and the handshake message."""
        raw, hs = b"", b""
        while True:
            head = _recv(conn, 5)
            body = _recv(conn, int.from_bytes(head[3:5], "big"))
            raw += head + body
            if head[0] != 22:
                raise ValueError(f"not a handshake record: {head[0]}")
            hs += body
            if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
                return raw, hs

    def _serve(self, conn, peer):
        try:
            conn.settimeout(30)
            raw, hs = self._read_hello(conn)
            hello = parse_client_hello(hs)
            hello.pop("_tp_raw", None)
            hello["ja4"] = "t" + hello["ja4"][1:]
            hello["ja4_r"] = "t" + hello["ja4_r"][1:]
            if self.after_quic and time.monotonic() - QUIC_HELLOS.get(peer[0], -1e9) < 5:
                time.sleep(self.after_quic)
            inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
            tls = self.ctx.wrap_bio(inc, out, server_side=True)
            inc.write(raw)
            while True:
                try:
                    tls.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    if out.pending:
                        conn.sendall(out.read())
                    chunk = conn.recv(65536)
                    if not chunk:
                        self.log.write("tls", peer, hello=hello, error="closed during handshake")
                        self.log.say(f"TLS  {peer[0]} {hello['ja4']}  (closed in handshake: certificate not trusted?)")
                        return
                    inc.write(chunk)
            if out.pending:
                conn.sendall(out.read())
            alpn = tls.selected_alpn_protocol() or "http/1.1"
            conn_info = {"alpn": alpn, "tls_version": tls.version(), "cipher": tls.cipher()[0],
                         "resumed": tls.session_reused}
            self.log.write("tls", peer, hello=hello, **conn_info)
            self.log.say(f"TLS  {peer[0]} {hello['ja4']} alpn={alpn} psk={hello['psk']} resumed={tls.session_reused}")
            io = _TLSIO(conn, tls, inc, out)
            # close idle connections, so that the next load opens a new one (a resumed
            # ClientHello, or HTTP/3 after the Alt-Svc)
            conn.settimeout(self.idle)
            if alpn == "h2":
                self._h2(io, peer, hello)
            else:
                self._h1(io, peer, hello)
        except (EOFError, ConnectionError, socket.timeout, ssl.SSLError):
            pass
        except Exception as exc:  # noqa: BLE001
            self.log.say(f"TCP error {peer}: {exc!r}")
        finally:
            conn.close()

    def _info(self, proto: str, hello: dict, headers) -> dict:
        return {"proto": proto, "ja4": hello["ja4"], "ja3_md5": hello["ja3_md5"], "ua": _ua(headers)}

    def _h1(self, io, peer, hello):
        buf = b""
        while True:
            while b"\r\n\r\n" not in buf:
                chunk = io.recv()
                if not chunk:
                    return
                buf += chunk
            head, buf = buf.split(b"\r\n\r\n", 1)
            lines = head.decode("latin-1").split("\r\n")
            method, path, version = (lines[0].split(" ", 2) + ["", ""])[:3]
            headers = [tuple(x.split(": ", 1)) if ": " in x else (x.split(":", 1)[0], x.split(":", 1)[-1].lstrip())
                       for x in lines[1:]]
            n = next((int(v) for k, v in headers if k.lower() == "content-length"), 0)
            while len(buf) < n:
                chunk = io.recv()
                if not chunk:
                    break
                buf += chunk
            body, buf = buf[:n], buf[n:]
            self.log.write("request", peer, proto="http/1.1", method=method, path=path, version=version,
                           headers=[list(h) for h in headers], body_len=len(body), ja4=hello["ja4"])
            self.log.say(f"H1   {method} {path}  {_ua(headers)[:90]}")
            status, ctype, payload = respond(path, method, self._info("http/1.1", hello, headers))
            alt = f'Alt-Svc: h3=":{self.port}"; ma=86400\r\n' if self.alt else ""
            io.send((f"HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(payload)}\r\n"
                     f"Cache-Control: no-store\r\n{alt}\r\n").encode() + payload)

    def _h2(self, io, peer, hello):
        import h2.config
        import h2.connection
        import h2.events
        cfg = h2.config.H2Configuration(client_side=False, header_encoding="utf-8", validate_inbound_headers=False,
                                        normalize_inbound_headers=False)
        h2c = h2.connection.H2Connection(config=cfg)
        h2c.initiate_connection()
        io.send(h2c.data_to_send())
        raw, preface_logged = b"", False
        bodies: dict[int, bytearray] = {}
        heads: dict[int, list] = {}
        while True:
            try:
                data = io.recv()
            except socket.timeout:
                h2c.close_connection()
                io.send(h2c.data_to_send())
                return
            if not data:
                return
            if len(raw) < 65536:
                raw += data
                frames = _h2_frames(raw)
                if not preface_logged and any(t == 1 for t, _, _, _ in frames):
                    preface_logged = True
                    s = summarize_h2(frames)
                    order = [{"type": t, "flags": f, "stream": sid, "len": len(p)} for t, f, sid, p in frames[:12]]
                    self.log.write("h2_preface", peer, akamai=s.get("akamai"), header_priority=s.get("header_priority"),
                                   frames=order, ja4=hello["ja4"])
                    self.log.say(f"H2   akamai {s.get('akamai')}")
            try:
                events = h2c.receive_data(data)
            except Exception as exc:  # noqa: BLE001
                self.log.say(f"h2 error: {exc!r}")
                return
            for ev in events:
                if isinstance(ev, h2.events.RequestReceived):
                    heads[ev.stream_id] = [list(h) for h in ev.headers]
                    bodies[ev.stream_id] = bytearray()
                    if ev.stream_ended:
                        self._h2_answer(h2c, ev.stream_id, heads, bodies, peer, hello)
                elif isinstance(ev, h2.events.DataReceived):
                    bodies.setdefault(ev.stream_id, bytearray()).extend(ev.data)
                    h2c.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    if ev.stream_ended:
                        self._h2_answer(h2c, ev.stream_id, heads, bodies, peer, hello)
                elif isinstance(ev, h2.events.StreamEnded) and ev.stream_id in heads:
                    self._h2_answer(h2c, ev.stream_id, heads, bodies, peer, hello)
                elif isinstance(ev, h2.events.ConnectionTerminated):
                    io.send(h2c.data_to_send())
                    return
            io.send(h2c.data_to_send())

    def _h2_answer(self, h2c, sid, heads, bodies, peer, hello):
        headers = heads.pop(sid, None)
        if headers is None:
            return
        body = bodies.pop(sid, b"")
        hd = {k: v for k, v in headers}
        path, method = hd.get(":path", "/"), hd.get(":method", "GET")
        self.log.write("request", peer, proto="h2", stream=sid, method=method, path=path, headers=headers,
                       body_len=len(body), ja4=hello["ja4"])
        self.log.say(f"H2   {method} {path}  {_ua(headers)[:90]}")
        status, ctype, payload = respond(path, method, self._info("h2", hello, headers))
        out = [(":status", str(status)), ("content-type", ctype), ("content-length", str(len(payload))),
               ("cache-control", "no-store")]
        if self.alt:
            out.append(("alt-svc", f'h3=":{self.port}"; ma=86400'))
        h2c.send_headers(sid, out)
        h2c.send_data(sid, payload, end_stream=True)


class _TLSIO:
    def __init__(self, conn, tls, inc, out):
        self.conn, self.tls, self.inc, self.out = conn, tls, inc, out

    def recv(self) -> bytes:
        while True:
            try:
                return self.tls.read(65536)
            except ssl.SSLWantReadError:
                if self.out.pending:
                    self.conn.sendall(self.out.read())
                chunk = self.conn.recv(65536)
                if not chunk:
                    return b""
                self.inc.write(chunk)
            except ssl.SSLZeroReturnError:
                return b""

    def send(self, data: bytes) -> None:
        if data:
            self.tls.write(data)
        if self.out.pending:
            self.conn.sendall(self.out.read())


def _recv(conn, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


class PlainServer:
    def __init__(self, ip: str, port: int, landing: bytes, ca_der: bytes, log: Log):
        self.landing, self.ca_der, self.log = landing, ca_der, log
        self.sock = socket.create_server((ip, port), backlog=32)
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, peer = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn, peer), daemon=True).start()

    def _serve(self, conn, peer):
        try:
            conn.settimeout(15)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
            lines = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
            path = (lines[0].split(" ") + ["/", ""])[1]
            self.log.write("plain_request", peer, request_line=lines[0],
                           headers=[x.split(": ", 1) for x in lines[1:]])
            self.log.say(f"HTTP {lines[0]}")
            if path.startswith("/ca.cer"):
                ctype, body = "application/x-x509-ca-cert", self.ca_der
            else:
                ctype, body = "text/html; charset=utf-8", self.landing
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
                         f"Connection: close\r\n\r\n".encode() + body)
        except Exception:  # noqa: BLE001
            pass
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# UDP: HTTP/3
# ---------------------------------------------------------------------------

class H3Server:
    def __init__(self, ip: str, port: int, chain: str, key: str, log: Log, idle: float = 60.0):
        self.recorder = Recorder()
        self.idle = idle
        self.log = log
        self.loop = asyncio.SelectorEventLoop()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((ip, port))
        self.chain, self.key = chain, key
        self.reported: set[bytes] = set()
        self.hellos: set[bytes] = set()
        self.server = None
        ready = threading.Event()
        self.thread = threading.Thread(target=self._run, args=(ready,), daemon=True)
        self.thread.start()
        ready.wait(10)

    def close(self) -> None:
        """Stop the loop and close the QUIC server, the loop and the UDP socket."""
        _stop_loop(self.loop, self.thread, self.server, self.udp)

    def _run(self, ready):
        asyncio.set_event_loop(self.loop)
        recorder, log, srv = self.recorder, self.log, self
        cfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN, max_datagram_frame_size=65536,
                                idle_timeout=self.idle)
        cfg.load_cert_chain(self.chain, self.key)

        class Proto(QuicConnectionProtocol):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                self.h3 = H3Connection(self._quic, enable_webtransport=False)
                self.cap = None

            def quic_event_received(self, event):
                if self.cap is None:
                    self.cap = recorder.conn_for(self._quic._original_destination_connection_id)
                if isinstance(event, StreamDataReceived) and self.cap is not None:
                    with recorder.lock:
                        if event.stream_id not in self.cap.streams:
                            self.cap.streams[event.stream_id] = bytearray()
                            self.cap.stream_order.append(event.stream_id)
                        self.cap.streams[event.stream_id] += event.data
                for ev in self.h3.handle_event(event):
                    if isinstance(ev, HeadersReceived):
                        headers = [[k.decode(errors="replace"), v.decode(errors="replace")] for k, v in ev.headers]
                        if self.cap is not None:
                            with recorder.lock:
                                self.cap.requests.append({"stream": ev.stream_id, "headers": headers})
                            srv.report(self.cap)
                        hd = dict(headers)
                        path, method = hd.get(":path", "/"), hd.get(":method", "GET")
                        hello = (self.cap.hello if self.cap else None) or {}
                        log.write("request", self._quic._network_paths[0].addr if self._quic._network_paths else None,
                                  proto="h3", stream=ev.stream_id, method=method, path=path, headers=headers,
                                  ja4=hello.get("ja4"))
                        log.say(f"H3   {method} {path}  {_ua(headers)[:90]}")
                        info = {"proto": "h3", "ja4": hello.get("ja4"), "ja3_md5": hello.get("ja3_md5"),
                                "ua": _ua(headers)}
                        status, ctype, payload = respond(path, method, info)
                        self.h3.send_headers(ev.stream_id, [(b":status", str(status).encode()),
                                                            (b"content-type", ctype.encode()),
                                                            (b"content-length", str(len(payload)).encode()),
                                                            (b"cache-control", b"no-store")])
                        self.h3.send_data(ev.stream_id, payload, end_stream=True)
                        self.transmit()

        async def start():
            _, server = await self.loop.create_datagram_endpoint(
                lambda: QuicServer(configuration=cfg, create_protocol=Proto), sock=self.udp)
            self.server = server
            orig = server.datagram_received

            def tap(data, addr):
                try:
                    _new_connection(recorder, data, addr)
                    recorder.datagram(data, addr)
                    cap = recorder.by_addr.get(addr)
                    if cap is not None and cap.hello and cap.odcid not in srv.hellos:
                        srv.hellos.add(cap.odcid)
                        QUIC_HELLOS[addr[0]] = time.monotonic()
                        log.write("quic_hello", addr, hello=cap.hello, version=f"0x{cap.version:08x}")
                        log.say(f"QUIC {addr[0]} hello {cap.hello['ja4']} psk={cap.hello['psk']}")
                except Exception as exc:  # noqa: BLE001
                    print("capture error:", exc, file=sys.stderr)
                orig(data, addr)

            server.datagram_received = tap
            ready.set()

        self.loop.run_until_complete(start())
        self.loop.run_forever()

    def report(self, cap) -> None:
        """Log the QUIC layers of a connection once its first request has arrived."""
        if cap.odcid in self.reported:
            return
        self.reported.add(cap.odcid)

        def later():
            time.sleep(1.5)
            res = cap.result()
            self.log.write("quic", cap.addr, **res)
            hello = res.get("tls") or {}
            self.log.say(f"QUIC {cap.addr[0]} {hello.get('ja4')} version={res['quic']['version']}")
        threading.Thread(target=later, daemon=True).start()


def _new_connection(recorder: Recorder, data: bytes, addr) -> None:
    """Recorder ties Initial packets to a client by address, since the client's later
    Initials carry the server's connection ID. A long-running server sees several
    connections from one address: an Initial whose (unknown) destination ID yields
    working keys starts a new connection, so the old capture is let go."""
    from h3_capture import ConnCapture
    if len(data) < 7 or not data[0] & 0x80 or (data[0] & 0x30) >> 4 != 0:
        return
    with recorder.lock:
        old = recorder.by_addr.get(addr)
        dl = data[5]
        dcid = data[6:6 + dl]
        if old is None or dcid in recorder.conns:
            return
        version = int.from_bytes(data[1:5], "big")
        q = 6 + dl
        q += 1 + data[q]
        token_len, q = _varint(data, q)
        q += token_len
        length, q = _varint(data, q)
        probe = ConnCapture(dcid, version, addr)
        try:
            probe.pair.decrypt_packet(data[:q + length], q, 0)
        except Exception:  # noqa: BLE001 - not a fresh connection
            return
        del recorder.by_addr[addr]


# ---------------------------------------------------------------------------
# summary
# ---------------------------------------------------------------------------

def summary(path: Path) -> None:
    recs = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    seen = set()
    for r in recs:
        k = r["kind"]
        if k == "tls":
            h = r["hello"]
            key = (h["ja4"], h["psk"], r.get("alpn"))
            if key in seen:
                continue
            seen.add(key)
            print(f"TLS  {h['ja4']}  psk={h['psk']} alpn={r.get('alpn')} groups={h['groups']} "
                  f"key_share={h['key_share']}")
        elif k == "h2_preface":
            print(f"H2   {r['akamai']}  header_priority={r.get('header_priority')}")
        elif k == "quic":
            h = r.get("tls") or {}
            print(f"QUIC {h.get('ja4')}  {r['quic']['version']} dcid={r['quic']['dcid_len']} "
                  f"dgram={r['quic']['initial_datagrams'][:2]}")
        elif k == "request":
            names = [n for n, _ in r["headers"]]
            print(f"{r['proto']:8} {r['method']:4} {r['path']:22} {names}")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--ip", required=True)
    s.add_argument("--out", default=os.environ.get("TAMAMO_CAPTURES", "captures"))
    s.add_argument("--state", default="capture-ca")
    s.add_argument("--no-alt-svc", action="store_true", help="do not advertise HTTP/3")
    s.add_argument("--idle", type=float, default=4.0, help="close TCP connections idle this long (s)")
    s.add_argument("--quic-idle", type=float, default=60.0,
                   help="the QUIC idle timeout (s): a short one makes each load open a new connection")
    s.add_argument("--tcp-delay-after-quic", type=float, default=0.0, metavar="S",
                   help="delay the TCP handshake of a client that just sent a QUIC hello (s), "
                        "so HTTP/3 wins the race")
    s.add_argument("--name", default="tamamo-capture.local", help="the host name answered over mDNS")
    s.add_argument("--no-mdns", action="store_true")
    s.add_argument("--extra-ports", action="store_true",
                   help=f"also serve {AUX_H2_PORT} (h2, no Alt-Svc) and {AUX_H1_PORT} (http/1.1 only) for /auto")
    m = sub.add_parser("summary")
    m.add_argument("file")
    a = ap.parse_args()
    if a.cmd == "summary":
        summary(Path(a.file))
        return
    from cryptography.hazmat.primitives import serialization
    state, out = Path(a.state), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    names = [a.name, a.ip.replace(".", "-") + ".sslip.io"]
    host = a.name
    ca, ca_key = ensure_ca(state, a.ip, names)
    chain, key = make_leaf(state, ca, ca_key, a.ip, names)
    log = Log(out / f"capture-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.jsonl")
    if not a.no_mdns and a.name.endswith(".local"):
        MDNSResponder(a.name, a.ip, log)
    ca_name = ca.subject.rfc4514_string().split("=", 1)[1]
    landing = LANDING.format(ip=a.ip, host=host, tls=TLS_PORT, ca_name=ca_name).encode()
    PlainServer(a.ip, HTTP_PORT, landing, ca.public_bytes(serialization.Encoding.DER), log)
    TLSServer.after_quic = a.tcp_delay_after_quic
    TLSServer(a.ip, TLS_PORT, chain, key, log, alt_svc=not a.no_alt_svc, idle=a.idle)
    H3Server(a.ip, TLS_PORT, chain, key, log, idle=a.quic_idle)
    main_origin = f"https://{host}:{TLS_PORT}"
    AUTO_ORIGINS[:] = [main_origin]
    if a.extra_ports:
        TLSServer(a.ip, AUX_H2_PORT, chain, key, log, alt_svc=False, idle=a.idle, alpn=("h2",))
        TLSServer(a.ip, AUX_H1_PORT, chain, key, log, alt_svc=False, idle=a.idle, alpn=("http/1.1",))
        # h2 and http/1.1 first, then the main origin twice: the second visit follows
        # the Alt-Svc of the first, so it may run over HTTP/3
        AUTO_ORIGINS[:] = [f"https://{host}:{AUX_H2_PORT}", f"https://{host}:{AUX_H1_PORT}",
                           main_origin, main_origin]
    Log.say(f"open http://{a.ip}:{HTTP_PORT}/ on the device; log: {log.path}")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
