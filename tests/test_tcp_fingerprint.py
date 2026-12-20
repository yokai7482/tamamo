"""TCP/IP (SYN) fingerprint: the parser and JA4T against published values, the table of
expected SYNs per OS family, the profile -> OS mapping, the verdicts, the echo flow
(a local echo server; no outside service), and scripts/syn_echo.py with an injected SYN.

The Linux socket options of syn_echo.py (TCP_SAVE_SYN / TCP_SAVED_SYN) are not exercised
here: they need a Linux kernel; the tests inject the saved SYN instead."""
from __future__ import annotations

import json
import struct
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import tamamo
from tamamo import _tcpfp
from tamamo._tcpfp import (OS_FAMILIES, TCP_SIGNATURES, SynParseError, format_report, ja4t, observed_syn,
                           parse_syn, profile_os_family, tcp_fingerprint)
from tamamo.profiles import ALL_IDENTIFIERS

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import syn_echo  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------------------
# hand-built SYNs
# ---------------------------------------------------------------------------

MSS = bytes.fromhex("020405b4")  # MSS 1460
SOK = bytes.fromhex("0402")
NOP = b"\x01"


def ws(shift: int) -> bytes: return bytes([3, 3, shift])


def ts(value: int = 0x12345678, echo: int = 0) -> bytes: return b"\x08\x0a" + struct.pack("!II", value, echo)


def tcp_header(options: bytes, window: int, flags: int = 0x002, seq: int = 0x01020304, ack: int = 0,
               urgent: int = 0) -> bytes:
    assert len(options) % 4 == 0
    doff = (20 + len(options)) // 4
    return struct.pack("!HHIIHHHH", 51000, 443, seq, ack, (doff << 12) | flags, window, 0, urgent) + options


def ipv4_syn(options: bytes, window: int, ttl: int = 64, df: bool = True, ip_id: int = 0x1234, tos: int = 0,
             proto: int = 6, frag: int = 0, **tcp: int) -> bytes:
    segment = tcp_header(options, window, **tcp)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, tos, 20 + len(segment), ip_id, (0x4000 if df else 0) | frag,
                         ttl, proto, 0, bytes([192, 0, 2, 10]), bytes([198, 51, 100, 7]))
    return header + segment


def ipv6_syn(options: bytes, window: int, hop_limit: int = 64, flow: int = 0, extension: bytes = b"",
             **tcp: int) -> bytes:
    segment = tcp_header(options, window, **tcp)
    nxt = 0 if extension else 6
    first = (6 << 28) | flow
    src = bytes.fromhex("20010db8000000000000000000000001")
    dst = bytes.fromhex("20010db8000000000000000000000002")
    return struct.pack("!IHBB", first, len(extension) + len(segment), nxt, hop_limit) + src + dst + extension + segment


# FoxIO's published JA4T values (README example table; JA4T blog, 2024), rebuilt as packets
WINDOWS_11 = ipv4_syn(MSS + NOP + ws(8) + NOP + NOP + SOK, 64240, ttl=128)
MACOS = ipv4_syn(MSS + NOP + ws(6) + NOP + NOP + ts() + SOK + b"\x00\x00", 65535, ip_id=0, flags=0x0C2)
LINUX = ipv4_syn(MSS + SOK + ts() + NOP + ws(7), 64240, ttl=57)
ANDROID_12 = ipv4_syn(MSS + SOK + ts() + NOP + ws(12), 42600)
ANDROID_13 = ipv4_syn(MSS + SOK + ts() + NOP + ws(9), 65535)


@pytest.mark.parametrize("syn, expected", [
    (WINDOWS_11, "64240_2-1-3-1-1-4_1460_8"),  # FoxIO README: "Windows 11"
    (MACOS, "65535_2-1-3-1-1-8-4-0-0_1460_6"),  # FoxIO JA4T blog: "OSX/iOS (all versions)"
    (LINUX, "64240_2-4-8-1-3_1460_7"),  # FoxIO JA4T blog: Linux
    (ANDROID_12, "42600_2-4-8-1-3_1460_12"),  # FoxIO JA4T blog: Android 12
    (ANDROID_13, "65535_2-4-8-1-3_1460_9"),  # FoxIO JA4T blog: Android 13
])
def test_foxio_vectors(syn, expected):
    assert parse_syn(syn)["ja4t"] == expected


def test_windows_fields():
    syn = parse_syn(WINDOWS_11)
    assert syn["ip_version"] == 4 and syn["src"] == "192.0.2.10" and syn["dst"] == "198.51.100.7"
    assert (syn["ttl"], syn["initial_ttl"], syn["hops"]) == (128, 128, 0)
    assert syn["df"] is True and syn["ip_id"] == 0x1234
    assert syn["options"] == [2, 1, 3, 1, 1, 4] and syn["layout"] == "mss,nop,ws,nop,nop,sok"
    assert (syn["mss"], syn["wscale"], syn["sack_permitted"], syn["timestamps"]) == (1460, 8, True, False)
    assert syn["tsval"] is None and syn["ecn_setup"] == "none" and syn["tcp_flags"] == ["SYN"]
    assert syn["quirks"] == ["df", "id+"]
    # p0f v3 raw signature: ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass (p0f.fp Windows 7/8 entries)
    assert syn["p0f"] == "4:128+0:0:1460:mss*44,8:mss,nop,ws,nop,nop,sok:df,id+:0"


def test_macos_fields_match_p0f_layout():
    syn = parse_syn(MACOS)
    assert syn["layout"] == "mss,nop,ws,nop,nop,ts,sok,eol+1"  # p0f.fp "Mac OS X" and "iOS"
    assert syn["layout"] == TCP_SIGNATURES["macos"]["p0f_layout"]
    assert syn["ecn_setup"] == "classic" and {"CWR", "ECE", "SYN"} == set(syn["tcp_flags"])
    assert syn["ip_id"] == 0 and syn["timestamps"] and syn["tsval"] == 0x12345678 and syn["tsecr"] == 0
    assert "ecn" in syn["quirks"] and "id+" not in syn["quirks"]


def test_linux_fields():
    syn = parse_syn(LINUX)
    assert syn["layout"] == "mss,sok,ts,nop,ws" == TCP_SIGNATURES["linux"]["p0f_layout"]
    assert (syn["ttl"], syn["initial_ttl"], syn["hops"]) == (57, 64, 7)
    assert syn["p0f"] == "4:57+7:0:1460:mss*44,7:mss,sok,ts,nop,ws:df,id+:0"


def test_ipv6_with_extension_header():
    hop_by_hop = bytes([6, 0]) + bytes(6)  # next header TCP, 8 bytes, PadN
    syn = parse_syn(ipv6_syn(bytes.fromhex("020405a0") + SOK + ts() + NOP + ws(7), 64800, hop_limit=60,
                             flow=0x12345, extension=hop_by_hop))
    assert syn["ip_version"] == 6 and syn["src"] == "2001:db8::1" and syn["dst"] == "2001:db8::2"
    assert (syn["ttl"], syn["initial_ttl"]) == (60, 64)
    assert syn["df"] is None and syn["ip_id"] is None and syn["flow_label"] == 0x12345
    assert syn["ja4t"] == "64800_2-4-8-1-3_1440_7" and syn["ip_options_length"] == 8
    assert "flow" in syn["quirks"] and syn["p0f"].startswith("6:60+4:8:1440:mss*45,7:")


def test_no_options_and_quirks():
    syn = parse_syn(ipv4_syn(b"", 8192, df=False, ip_id=0, seq=0, flags=0x02A, urgent=5))
    assert syn["options"] == [] and syn["mss"] is None and syn["wscale"] is None
    assert syn["ja4t"] == "8192_00_00_00"  # absent parts: "00", as FoxIO's Zeek script prints them
    # Zeek / Wireshark: the MSS with two digits at least, window scale 0 as "00"
    assert ja4t(65535, [2, 1, 3], 1460, 0) == "65535_2-1-3_1460_00" and ja4t(1000, [2], 5, 14) == "1000_2_05_14"
    assert syn["layout"] == "" and {"id-", "seq-", "urgf+", "pushf+"} <= set(syn["quirks"])


def test_odd_options():
    tfo = bytes([34, 2])  # TCP Fast Open cookie request
    syn = parse_syn(ipv4_syn(MSS + SOK + ts(0, 7) + NOP + ws(15) + tfo + NOP + NOP, 65535))
    assert syn["options"] == [2, 4, 8, 1, 3, 34, 1, 1] and syn["layout"].endswith("ws,?34,nop,nop")
    assert {"ts1-", "ts2+", "exws"} <= set(syn["quirks"])
    # zero padding after EOL counts as kind 0 in JA4T, up to the first nonzero byte (FoxIO's
    # Zeek script stops at the EOL; its published macOS value keeps the padding: -0-0)
    trailing = parse_syn(ipv4_syn(MSS + b"\x00\x00\x07\x00", 1000))
    assert trailing["options"] == [2, 0, 0] and trailing["layout"] == "mss,eol+3"
    assert trailing["quirks"] == ["df", "id+", "opt+"]


@pytest.mark.parametrize("options, kinds, mss, layout", [
    (bytes([2, 8, 5, 0xb4]), [2], 1460, "mss"),  # MSS with length 8: p0f reads its fixed 4 bytes
    (bytes([2, 3, 5, 1]), [2], 1281, "mss"),
    (bytes([1, 1, 1, 30]), [1, 1, 1, 30], None, "nop,nop,nop,?30"),  # no length byte
    (bytes([30, 1, 1, 1]), [30], None, "?30"),  # length 1
    (bytes([5, 4, 0, 0]), [5], None, "sack"),  # SACK shorter than 10 bytes
    (MSS + bytes([8, 10, 0, 0]), [2, 8], 1460, "mss,ts"),  # truncated timestamps
])
def test_bad_options_are_a_quirk(options, kinds, mss, layout):
    # p0f marks broken options "bad" and still fingerprints the SYN
    syn = parse_syn(ipv4_syn(options, 1000))
    assert syn["options"] == kinds and syn["mss"] == mss and syn["layout"] == layout
    assert syn["quirks"][-1] == "bad" and syn["ja4t"].startswith(f"1000_{'-'.join(map(str, kinds))}_")


def test_quirks_in_p0f_order():
    apple = parse_syn(ipv6_syn(MSS + NOP + ws(6) + NOP + NOP + ts() + SOK + b"\x00\x00", 65535, flow=0x12345,
                               flags=0x0C2))
    assert apple["quirks"] == ["ecn", "flow"]
    odd = parse_syn(ipv4_syn(MSS, 1000, frag=0x8000, tos=1, flags=0x0EC2, seq=0, urgent=1))
    # the reserved IP bit is "0+" once; the TCP reserved bits are no p0f quirk; ECN once
    assert odd["quirks"] == ["df", "id+", "ecn", "0+", "seq-", "uptr+"]
    assert odd["p0f"] == "4:64+0:0:1460:1000,0:mss:df,id+,ecn,0+,seq-,uptr+:0"


def test_p0f_raw_signature():
    assert parse_syn(WINDOWS_11)["p0f"] == "4:128+0:0:1460:mss*44,8:mss,nop,ws,nop,nop,sok:df,id+:0"
    assert parse_syn(LINUX)["p0f"] == "4:57+7:0:1460:mss*44,7:mss,sok,ts,nop,ws:df,id+:0"
    # no MSS: p0f prints 0 (only a SYN-ACK echoing p0f-sendsyn's MSS gets "*")
    assert parse_syn(ipv4_syn(b"", 8192))["p0f"] == "4:64+0:0:0:8192,0::df,id+:0"
    # a window that is a multiple of the MTU, not of the MSS
    assert parse_syn(ipv4_syn(MSS, 3000))["p0f"].split(":")[4] == "mtu*2,0"


def test_syn_ack_is_ja4ts():
    syn = parse_syn(ipv4_syn(MSS + SOK + ts(5, 9) + NOP + ws(7), 65160, flags=0x012, ack=77))
    assert syn["syn_ack"] and "ja4t" not in syn and syn["ja4ts"] == "65160_2-4-8-1-3_1460_7"
    assert "ts2+" not in syn["quirks"]


def test_accurate_ecn():
    assert parse_syn(ipv4_syn(MSS, 1000, flags=0x1C2))["ecn_setup"] == "accecn"
    assert parse_syn(ipv4_syn(MSS, 1000, flags=0x042))["ecn_setup"] == "other"


@pytest.mark.parametrize("data, message", [
    (b"\x45" + bytes(10), "too short"),
    (b"\x55" + bytes(39), "IP version 5"),
    (b"\x44" + bytes(39), "bad IPv4 header length"),
    (ipv4_syn(MSS, 1000, proto=17), "not TCP"),
    (ipv4_syn(MSS, 1000, frag=0x2000), "fragment"),
    (ipv4_syn(MSS, 1000)[:30], "too short for a TCP header"),
    (ipv4_syn(MSS, 1000, flags=0x010), "SYN flag is not set"),
    (ipv4_syn(MSS, 1000, flags=0x006), "RST or FIN"),
    (ipv6_syn(MSS, 1000)[:39], "too short for an IPv6 header"),
    (ipv6_syn(MSS, 1000, extension=bytes([17, 0]) + bytes(6)), "next header 17"),
])
def test_malformed(data, message):
    with pytest.raises(SynParseError, match=message): parse_syn(data)


def test_parse_syn_type_and_valueerror():
    with pytest.raises(TypeError): parse_syn("4500")  # type: ignore[arg-type]
    assert issubclass(SynParseError, ValueError)
    assert parse_syn(bytearray(LINUX))["ja4t"] == parse_syn(memoryview(LINUX))["ja4t"]


def test_ja4t_helper_and_initial_ttl():
    assert ja4t(64240, [2, 1, 3, 1, 1, 4], 1460, 8) == "64240_2-1-3-1-1-4_1460_8"
    assert [_tcpfp.initial_ttl(t) for t in (1, 32, 33, 64, 65, 128, 129, 255)] == [32, 32, 64, 64, 128, 128, 255, 255]


# ---------------------------------------------------------------------------
# echo replies
# ---------------------------------------------------------------------------

def test_zardaxt_classify_document():
    document = json.loads((FIXTURES / "zardaxt_classify.json").read_text(encoding="utf-8"))
    syn = observed_syn(document)
    assert syn["source"] == "zardaxt" and syn["client"] == "203.0.113.73"
    assert syn["ja4t"] == "64240_2-4-8-1-3_1460_9" and syn["layout"] == "mss,sok,ts,nop,ws"
    assert (syn["ttl"], syn["initial_ttl"], syn["df"], syn["ip_id"]) == (56, 64, True, 22809)
    assert syn["classifier"]["os"] == "Linux"


def test_zardaxt_options_with_eol_and_unknown_kind():
    fp = {"tcp_options": "M1360,N,W6,N,N,T,S,E,E,", "ip_ttl": 52, "tcp_window_size": 65535, "tcp_mss": 1360,
          "tcp_window_scaling": 6, "tcp_flags": 194, "ip_df": 1, "ip_id": 0, "tcp_timestamp": 1}
    syn = observed_syn({"fp": fp})
    assert syn["ja4t"] == "65535_2-1-3-1-1-8-4-0-0_1360_6" and syn["ecn_setup"] == "classic"
    assert observed_syn({"fp": dict(fp, tcp_options="M1360,S,T,N,W10,U34,N,N,")})["options"][-3:] == [34, 1, 1]
    with pytest.raises(ValueError, match="unknown option"): observed_syn({"fp": dict(fp, tcp_options="M1,Q")})


def test_echo_documents():
    document = {"format": "tamamo.syn-echo", "version": 1, "client": "192.0.2.10:51000",
                "user_agent": "UA", "syn_hex": LINUX.hex(), "syn": {"ja4t": "ignored"}}
    syn = observed_syn(document)
    assert syn["ja4t"] == "64240_2-4-8-1-3_1460_7" and syn["source"] == "syn_echo" and syn["user_agent"] == "UA"
    with pytest.raises(ValueError, match="saw no SYN: boom"):
        observed_syn({"format": "tamamo.syn-echo", "syn_hex": None, "error": "boom"})
    with pytest.raises(ValueError, match="no known format"): observed_syn({"hello": 1})
    with pytest.raises(ValueError, match="not a JSON object"): observed_syn([1])


ZARDAXT_FP = {"tcp_options": "M1460,S,T,N,W9,", "ip_ttl": 56, "tcp_window_size": 64240, "tcp_mss": 1460,
              "tcp_window_scaling": 9, "tcp_flags": 2, "ip_df": 1, "ip_id": 1}


@pytest.mark.parametrize("document, message", [
    ({"format": "tamamo.syn-echo", "syn_hex": 123}, "not a string"),
    ({"format": "tamamo.syn-echo", "syn_hex": "zz"}, "not hexadecimal"),
    ({"format": "tamamo.syn-echo", "syn_hex": LINUX.hex(), "client": 5}, "client"),
    ({"fp": {k: v for k, v in ZARDAXT_FP.items() if k != "ip_ttl"}}, "ip_ttl"),
    ({"fp": dict(ZARDAXT_FP, ip_ttl=300)}, "ip_ttl"),
    ({"fp": dict(ZARDAXT_FP, ip_ttl=True)}, "ip_ttl"),
    ({"fp": dict(ZARDAXT_FP, ip_tos="x8")}, "ip_tos"),
    ({"fp": dict(ZARDAXT_FP, tcp_window_size=-1)}, "tcp_window_size"),
    ({"fp": dict(ZARDAXT_FP, tcp_options=["M1460"])}, "tcp_options"),
    ({"fp": dict(ZARDAXT_FP, tcp_options="U300,")}, "option"),
])
def test_malformed_echo_replies_are_valueerror(document, message):
    # a broken or hostile echo server: ValueError (command line: exit 8), never a TypeError,
    # KeyError or StopIteration from deep inside the parser
    with pytest.raises(ValueError, match=message): observed_syn(document)


def test_initial_ttl_range():
    assert (_tcpfp.initial_ttl(0), _tcpfp.initial_ttl(255)) == (32, 255)
    for bad in (-1, 256, 300, True, "64", None):
        with pytest.raises(ValueError): _tcpfp.initial_ttl(bad)


# ---------------------------------------------------------------------------
# table and profile mapping
# ---------------------------------------------------------------------------

def test_table_is_self_consistent():
    assert set(OS_FAMILIES) == {"windows", "macos", "ios", "linux", "android"}
    for family, sig in TCP_SIGNATURES.items():
        assert sig["variants"], family
        for variant in sig["variants"]:
            window, kinds, mss, scale = variant["ja4t"].split("_")
            assert kinds in sig["layouts"] and int(scale) in sig["wscale"] and int(window) in sig["window"], variant
            assert mss == "1460" and variant["source"] in _tcpfp.SOURCES
            assert (8 in map(int, kinds.split("-"))) == sig["timestamps"]


def test_every_profile_has_an_os_family():
    for name in ALL_IDENTIFIERS:
        claimed = profile_os_family(name)
        assert claimed["os"] in OS_FAMILIES, name
    assert profile_os_family("okhttp4_android_13")["os"] == "android"
    assert profile_os_family("chrome_83_android")["os"] == "android"
    assert profile_os_family("cfnetwork_ios_27_2")["os"] == "ios"
    assert profile_os_family("safari_ios_27_2")["os"] == "ios"
    assert profile_os_family("safari_macos_27_2")["os"] == "macos"
    assert profile_os_family("chrome_160")["os"] == "windows"
    assert profile_os_family(None)["os"] == "windows"
    assert profile_os_family("chrome_160", "macos")["os"] == "macos"
    tor = profile_os_family("tor_145")
    assert tor["os"] == "windows" and "Tor exit" in tor["note"]
    with pytest.raises(ValueError): profile_os_family("no_such_profile")


# ---------------------------------------------------------------------------
# host expectations and verdicts (no traffic)
# ---------------------------------------------------------------------------

def test_linux_layout_follows_the_kernel():
    on = {"timestamps": True, "sack": True, "window_scaling": True, "tcp_rmem_max": 6291456, "rmem_max": 212992}
    assert _tcpfp._linuxLayout(on) == ("2-4-8-1-3", 7)
    assert _tcpfp._linuxLayout(dict(on, tcp_rmem_max=33554432)) == ("2-4-8-1-3", 10)  # Linux 6.16, >= 4 GB RAM
    assert _tcpfp._linuxLayout(dict(on, timestamps=False)) == ("2-1-1-4-1-3", 7)
    assert _tcpfp._linuxLayout(dict(on, sack=False)) == ("2-1-1-8-1-3", 7)
    assert _tcpfp._linuxLayout(dict(on, window_scaling=False)) == ("2-4-8", None)


def fake_host(monkeypatch, family: str, settings: dict) -> None:
    monkeypatch.setattr(_tcpfp, "_hostFamily", lambda: family)
    monkeypatch.setattr(_tcpfp, "_windowsSettings", lambda: dict(settings))
    monkeypatch.setattr(_tcpfp, "_linuxSettings", lambda: dict(settings))
    monkeypatch.setattr(_tcpfp, "_macSettings", lambda: dict(settings))


def test_expected_windows_host_with_timestamps(monkeypatch):
    fake_host(monkeypatch, "windows", {"timestamps": True, "ecn": False, "autotuning": "normal", "default_ttl": 128, "source": ["netsh"]})
    report = tcp_fingerprint("chrome_160", proxy="")
    assert report["basis"] == "expected, not observed" and report["observed"] is None
    assert report["host"]["expected"]["ja4t"] == "64240_2-1-3-4-8_1460_8"
    checks = {c["field"]: c["verdict"] for c in report["checks"]}
    assert checks["timestamps"] == "differs" and checks["initial_ttl"] == "match"
    assert report["verdict"] == "differs" and report["explanation"].startswith("Expected, not observed")
    assert any("timestamps=disabled" in item for item in report["advice"])


def test_expected_stock_windows_host_matches(monkeypatch):
    fake_host(monkeypatch, "windows", {"timestamps": False, "ecn": False, "autotuning": "normal", "default_ttl": 128, "source": []})
    report = tcp_fingerprint("edge_159", proxy="")
    assert report["host"]["expected"]["ja4t"] == "64240_2-1-3-1-1-4_1460_8"
    assert report["verdict"] == "match" and report["basis"] == "expected, not observed"
    assert "Expected, not observed" in report["explanation"] and not report["advice"]
    assert "Verdict: match (expected, not observed)" in format_report(report)


def fake_windows_commands(monkeypatch, netsh: str | None, powershell: str | None, registry: dict | None = None):
    """_windowsSettings() with canned netsh / PowerShell output and registry values."""
    def run(command, timeout=5):
        name = command[0].lower().replace("/", "\\")  # os.path.join joins with / off Windows
        assert name.endswith(("\\netsh.exe", "\\powershell.exe")) and ":" in name  # an absolute path
        return netsh if name.endswith("netsh.exe") else powershell
    monkeypatch.setattr(_tcpfp, "_run", run)
    if registry is None: monkeypatch.setitem(sys.modules, "winreg", None)  # ImportError: no registry
    else:
        class Key:
            def __enter__(self): return self
            def __exit__(self, *exc): return False
        def query(key, name):
            if name not in registry: raise OSError(name)
            return registry[name], 4
        fake = type(sys)("winreg")
        fake.HKEY_LOCAL_MACHINE, fake.OpenKey, fake.QueryValueEx = 0, lambda *a: Key(), query
        monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.setattr(_tcpfp, "_hostFamily", lambda: "windows")


# a localized netsh (German): the labels are translated, the values are not
LOCALIZED_NETSH = ("TCP-globale Parameter\n" + "-" * 30 + "\n"
                   "Autom. Abstimmungsgrad Empfangsfenster : normal\n"
                   "RFC 1323-Zeitstempel                   : enabled\n")


def test_localized_netsh_is_unknown_not_stock(monkeypatch):
    fake_windows_commands(monkeypatch, LOCALIZED_NETSH, None)
    settings = _tcpfp._windowsSettings()
    assert settings["timestamps"] is None and settings["autotuning"] is None and "could not be read" in settings["unknown"]
    report = tcp_fingerprint("chrome_160", proxy="")
    assert report["host"]["expected"]["options"] is None and report["host"]["expected"]["ja4t"] is None
    checks = {c["field"]: c["verdict"] for c in report["checks"]}
    assert checks["options"] == checks["timestamps"] == checks["wscale"] == "unknown"
    assert report["verdict"] == "unknown" and "could not be read" in report["explanation"]
    assert "Verdict: unknown" in format_report(report)


def test_windows_settings_without_netsh_labels(monkeypatch):
    # PowerShell's Get-NetTCPSetting: property names and values are not localized
    fake_windows_commands(monkeypatch, LOCALIZED_NETSH, "timestamps=Disabled\necn=Disabled\nautotuning=Normal\n")
    settings = _tcpfp._windowsSettings()
    assert (settings["timestamps"], settings["ecn"], settings["autotuning"]) == (False, False, "normal")
    assert "Get-NetTCPSetting" in settings["source"] and settings["unknown"] is None
    report = tcp_fingerprint("chrome_160", proxy="")
    assert report["host"]["expected"]["ja4t"] == "64240_2-1-3-1-1-4_1460_8" and report["verdict"] == "match"
    # the registry's Tcp1323Opts wins over PowerShell for timestamps; DefaultTTL is read too
    fake_windows_commands(monkeypatch, None, "autotuning=Normal\n", {"Tcp1323Opts": 3, "DefaultTTL": 64})
    settings = _tcpfp._windowsSettings()
    assert (settings["timestamps"], settings["autotuning"], settings["default_ttl"]) == (True, "normal", 64)
    assert "registry Tcp1323Opts" in settings["source"]


def test_windows_settings_from_english_netsh(monkeypatch):
    netsh = ("Receive Window Auto-Tuning Level    : restricted\nECN Capability                      : enabled\n"
             "RFC 1323 Timestamps                 : allowed\n")
    fake_windows_commands(monkeypatch, netsh, None)
    settings = _tcpfp._windowsSettings()
    # "allowed" is neither on nor off: unknown, and the reason names the value
    assert settings["timestamps"] is None and "'allowed'" in settings["unknown"]
    assert (settings["ecn"], settings["autotuning"]) == (True, "restricted")
    fake_windows_commands(monkeypatch, netsh.replace("allowed", "disabled"), None)
    host = _tcpfp.host_stack()
    assert host["expected"]["options"] == "2-1-3-1-1-4" and host["expected"]["wscale"] is None
    assert host["expected"]["ja4t"] is None and "auto-tuning level is restricted" in host["note"]


@pytest.mark.parametrize("syn, ja4t_value", [
    (ipv4_syn(bytes.fromhex("02040564") + NOP + ws(8) + NOP + NOP + SOK, 64860, ttl=128), "64860_2-1-3-1-1-4_1380_8"),
    (ipv4_syn(MSS + NOP + ws(8) + NOP + NOP + SOK, 62727, ttl=128), "62727_2-1-3-1-1-4_1460_8"),
    (ipv6_syn(bytes.fromhex("020405a0") + NOP + ws(8) + NOP + NOP + SOK, 64800, hop_limit=128), "64800_2-1-3-1-1-4_1440_8"),
])
def test_windows_window_is_a_multiple_of_the_mss(syn, ja4t_value):
    # FoxIO: Windows behind WireGuard (MSS 1380), Windows Server 2022 on AWS (7 x 8961), IPv6
    observed = observed_syn({"format": "tamamo.syn-echo", "syn_hex": syn.hex()})
    assert observed["ja4t"] == ja4t_value
    window = next(c for c in _tcpfp._checks(_tcpfp._summary(observed), "windows", observed["ip_version"])
                  if c["field"] == "window")
    assert window["verdict"] == "match" and window["or"] == "a multiple of the MSS"


def test_windows_window_not_a_multiple_differs():
    observed = observed_syn({"format": "tamamo.syn-echo",
                             "syn_hex": ipv4_syn(MSS + NOP + ws(8) + NOP + NOP + SOK, 50000, ttl=128).hex()})
    window = next(c for c in _tcpfp._checks(_tcpfp._summary(observed), "windows") if c["field"] == "window")
    assert window["verdict"] == "differs"
    macos = next(c for c in _tcpfp._checks(_tcpfp._summary(observed), "macos") if c["field"] == "window")
    assert macos["verdict"] == "differs" and "or" not in macos  # Apple sends 65535 whatever the MSS


def test_mac_settings_one_name_at_a_time(monkeypatch):
    calls = []

    def run(command, timeout=5):
        calls.append(command)
        assert command[:2] == ["/usr/sbin/sysctl", "-n"]
        return {"net.inet.tcp.rfc1323": "1\n", "net.inet.ip.ttl": "64\n"}.get(command[2])  # others fail
    monkeypatch.setattr(_tcpfp, "_run", run)
    settings = _tcpfp._macSettings()
    assert len(calls) == 4 and settings["timestamps"] is True and settings["default_ttl"] == 64
    assert settings["sack"] is None and settings["ecn"] is None


def test_host_without_a_table_entry(monkeypatch):
    monkeypatch.setattr(_tcpfp, "_hostFamily", lambda: None)
    report = tcp_fingerprint("chrome_160", proxy="")
    assert report["basis"] == "unknown" and report["verdict"] == "unknown"
    assert "no entry in the table" in report["explanation"] and "None" not in report["explanation"]
    assert "no table entry" in format_report(report)


def test_tor_note_does_not_overclaim():
    note = profile_os_family("tor_145")["note"]
    assert "Windows User-Agent" in note and "without that proxy it sees this host's SYN" in note


def test_linux_window_follows_tcp_rmem():
    assert _tcpfp._linuxWindow(131072) == 64240  # the stock default: 65536 rounded down to 44 x 1460
    assert _tcpfp._linuxWindow(262144) == 65535 and _tcpfp._linuxWindow(None) is None
    assert _tcpfp._linuxWindow(87380) == 42340  # an older default: 43690 -> 29 x 1460


def test_linux_tcp_ecn_values():
    assert _tcpfp._LINUX_ECN[2] == "none" and _tcpfp._LINUX_ECN[1] == _tcpfp._LINUX_ECN[4] == "classic"
    assert _tcpfp._LINUX_ECN[3] == "accecn" and _tcpfp._LINUX_ECN[5] == "none"


def test_expected_linux_host_against_ios(monkeypatch):
    fake_host(monkeypatch, "linux", {"timestamps": True, "sack": True, "window_scaling": True,
                                     "tcp_rmem_default": 131072, "tcp_rmem_max": 33554432, "rmem_max": 212992, "default_ttl": 64,
                                     "ecn": False, "source": []})
    report = tcp_fingerprint("safari_ios_27_2", trust_env=False)
    assert report["claimed_os"] == "ios" and report["host"]["expected"]["ja4t"] == "64240_2-4-8-1-3_1460_10"
    differing = {c["field"] for c in report["checks"] if c["verdict"] == "differs"}
    assert {"options", "wscale", "ip_id"} <= differing and "initial_ttl" not in differing
    assert any("Run on a host with iOS" in item for item in report["advice"])
    # an Android profile on that host fits
    assert tcp_fingerprint("okhttp4_android_13", trust_env=False)["verdict"] == "match"


def test_proxy_makes_it_unknown(monkeypatch):
    fake_host(monkeypatch, "windows", {"timestamps": False, "autotuning": "normal", "default_ttl": 128, "source": []})
    report = tcp_fingerprint("chrome_160", proxy="socks5://user:secret@127.0.0.1:1080")
    assert report["basis"] == "unknown" and report["verdict"] == "unknown"
    assert all(c["verdict"] == "unknown" for c in report["checks"])
    assert report["route"]["proxy"] == "socks5://127.0.0.1:1080" and "secret" not in json.dumps(report)
    assert any("echo_url=" in item for item in report["advice"])


def test_environment_proxy_and_quic_note(monkeypatch):
    fake_host(monkeypatch, "windows", {"timestamps": False, "autotuning": "normal", "default_ttl": 128, "source": []})
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"): monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    report = tcp_fingerprint("chrome_160")
    assert report["route"]["proxy"] == "http://proxy.example:3128" and report["route"]["source"].lower() == "https_proxy"
    assert tcp_fingerprint("chrome_160", trust_env=False)["route"]["proxy"] is None
    assert tcp_fingerprint("chrome_160", no_proxy="*")["route"]["proxy"] is None
    assert tcp_fingerprint("chrome_160", no_proxy="example.com")["route"]["proxy"] is not None
    quic = tcp_fingerprint("chrome_160", trust_env=False, udp_proxy="socks5://127.0.0.1:1080")
    assert any("QUIC" in note for note in quic["route"]["notes"])


PROXY_VARIABLES = ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
                   "NO_PROXY", "no_proxy")


@pytest.mark.parametrize("variable, value, shown", [
    ("HTTPS_PROXY", "alice:s3cret@proxy.example:3128", "http://proxy.example:3128"),  # no scheme: HTTP
    ("ALL_PROXY", "SOCKS5H://alice:s3cret@127.0.0.1:1080", "socks5h://127.0.0.1:1080"),
    ("HTTPS_PROXY", "http://alice:p%40ss%2Fs3cret@[::1]:8080", "http://[::1]:8080"),
])
def test_environment_proxy_label_hides_credentials(monkeypatch, variable, value, shown):
    fake_host(monkeypatch, "windows", {"timestamps": False, "autotuning": "normal", "default_ttl": 128, "source": []})
    for name in PROXY_VARIABLES: monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(variable, value)
    report = tcp_fingerprint("chrome_160")
    assert report["route"]["proxy"] == shown and report["basis"] == "unknown"
    for text in (json.dumps(report), format_report(report)):
        assert "s3cret" not in text and "alice" not in text


def test_bad_proxy_is_a_configuration_error(monkeypatch):
    fake_host(monkeypatch, "windows", {"timestamps": False, "autotuning": "normal", "default_ttl": 128, "source": []})
    for name in PROXY_VARIABLES: monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://alice:s3cret@proxy.example:99999")
    with pytest.raises(tamamo.SessionConfigurationError, match="invalid port") as caught: tcp_fingerprint("chrome_160")
    assert "s3cret" not in str(caught.value)
    assert tcp_fingerprint("chrome_160", trust_env=False)["route"]["proxy"] is None  # the variable is ignored
    with pytest.raises(tamamo.SessionConfigurationError, match="no scheme"):
        tcp_fingerprint("chrome_160", proxy="proxy.example:3128")
    with pytest.raises(tamamo.SessionConfigurationError, match="udp_proxy"):
        tcp_fingerprint("chrome_160", trust_env=False, udp_proxy="socks5://127.0.0.1:notaport")


def test_options_are_checked():
    with pytest.raises(tamamo.SessionConfigurationError): tcp_fingerprint("no_such_profile")
    with pytest.raises(TypeError): tcp_fingerprint("chrome_160", no_such_option=1)
    with pytest.raises(tamamo.SessionConfigurationError, match="once"):
        tcp_fingerprint("chrome_160", client_identifier="firefox_159")


def test_real_host_report_is_well_formed():
    report = tcp_fingerprint("chrome_160", proxy="")
    assert report["host"]["platform"] == sys.platform and report["basis"] in ("expected, not observed", "unknown")
    assert report["expected"]["ja4t"][0]["ja4t"] == "64240_2-1-3-1-1-4_1460_8"
    assert "TCP/IP fingerprint check for chrome_160" in format_report(report)
    json.dumps(report)


# ---------------------------------------------------------------------------
# syn_echo.py with an injected SYN
# ---------------------------------------------------------------------------

@pytest.fixture
def echo_server():
    servers = []

    def start(provider):
        server = syn_echo.make_server("127.0.0.1", 0, syn_provider=provider)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}/"
    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def fetch(url: str, method: str = "GET") -> tuple[int, bytes]:
    request = urllib.request.Request(url, method=method, headers={"User-Agent": "probe/1"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # loopback, never a proxy
    with opener.open(request, timeout=10) as response: return response.status, response.read()


def test_syn_echo_handler(echo_server):
    url = echo_server(lambda conn: LINUX)
    status, body = fetch(url + "any/path?x=1")
    document = json.loads(body)
    assert status == 200 and document["format"] == "tamamo.syn-echo" and document["version"] == 1
    assert document["syn_hex"] == LINUX.hex() and document["error"] is None
    assert document["syn"]["ja4t"] == "64240_2-4-8-1-3_1460_7" and document["user_agent"] == "probe/1"
    assert document["client"].startswith("127.0.0.1:")
    assert fetch(url, "HEAD") == (200, b"")


def test_syn_echo_without_a_saved_syn(echo_server):
    def refuse(conn):
        raise OSError(92, "Protocol not available")
    document = json.loads(fetch(echo_server(refuse))[1])
    assert document["syn"] is None and "no saved SYN" in document["error"]
    document = json.loads(fetch(echo_server(lambda conn: b""))[1])
    assert document["syn"] is None and "saved no SYN" in document["error"] and "SYN cookie" in document["error"]
    document = json.loads(fetch(echo_server(lambda conn: b"\x45junk" + bytes(20)))[1])
    assert document["syn"] is None and document["error"].startswith("unparsable SYN")


def test_syn_echo_client_reset_is_one_line(echo_server, capsys):
    import socket
    import time
    url = echo_server(lambda conn: LINUX)
    port = int(url.rsplit(":", 1)[1].strip("/"))
    client = socket.create_connection(("127.0.0.1", port))
    client.sendall(b"GET / HTTP/1.1\r\n")  # an unfinished request, then a reset
    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    client.close()
    for _ in range(50):
        err = capsys.readouterr().err
        if err: break
        time.sleep(0.05)
    assert "connection error" in err and "Traceback" not in err


def test_syn_echo_server_header_has_no_python_version(echo_server):
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(echo_server(lambda conn: LINUX),
                                                                             timeout=10) as response:
        assert response.headers["Server"] == "syn_echo"


def test_syn_echo_caps_connections(monkeypatch, echo_server, capsys):
    import socket
    monkeypatch.setattr(syn_echo, "MAX_CONNECTIONS", 1)
    url = echo_server(lambda conn: LINUX)
    port = int(url.rsplit(":", 1)[1].strip("/"))
    first = socket.create_connection(("127.0.0.1", port), timeout=5)  # holds the only slot
    try:
        second = socket.create_connection(("127.0.0.1", port), timeout=5)
        try: assert second.recv(1) == b""  # closed at once
        except ConnectionResetError: pass
        finally: second.close()
        assert "refused: 1 connections already open" in capsys.readouterr().err
    finally:
        first.close()


def test_syn_echo_connection_deadline(monkeypatch, echo_server):
    import socket
    import time
    monkeypatch.setattr(syn_echo, "CONNECTION_DEADLINE", 0.5)
    url = echo_server(lambda conn: LINUX)
    port = int(url.rsplit(":", 1)[1].strip("/"))
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    started, closed = time.monotonic(), False
    try:
        for byte in b"GET / HTTP/1.1\r\nX-Slow: " + b"a" * 40:  # a byte every 0.1 s: each read is quick
            try: client.sendall(bytes([byte]))
            except OSError:
                closed = True
                break
            time.sleep(0.1)
            if time.monotonic() - started > 3: break
        if not closed:
            client.settimeout(2)
            try: closed = client.recv(1) == b""
            except OSError: closed = True
    finally:
        client.close()
    assert closed and time.monotonic() - started < 4


def test_syn_echo_saved_syn_retries_a_larger_buffer():
    import errno

    class Conn:
        sizes: list = []

        def getsockopt(self, level, name, size):
            self.sizes.append(size)
            if size < 4096: raise OSError(errno.EINVAL, "Invalid argument")
            return LINUX
    conn = Conn()
    assert syn_echo.saved_syn(conn) == LINUX and conn.sizes == [512, 4096]


def test_syn_echo_listen_url():
    server = type("S", (), {"tls": None, "server_address": ("::", 8080, 0, 0)})()
    assert syn_echo.listen_url(server, "::") == "http://[::]:8080/"
    assert syn_echo.listen_url(server, "0.0.0.0") == "http://0.0.0.0:8080/"


def test_syn_echo_needs_linux(capsys):
    if sys.platform.startswith("linux"): pytest.skip("the refusal is for other systems")
    assert syn_echo.main(["--port", "0"]) == 2
    assert "needs Linux" in capsys.readouterr().err
    with pytest.raises(SystemExit, match="needs Linux"): syn_echo.make_server("127.0.0.1", 0)


def test_syn_echo_loads_the_package_parser():
    module = syn_echo.load_parser()
    assert Path(module.__file__).resolve() == (ROOT / "tamamo" / "_tcpfp.py").resolve()
    assert module.ECHO_FORMAT == _tcpfp.ECHO_FORMAT


# ---------------------------------------------------------------------------
# the echo flow through a tamamo session (needs the native library)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def native():
    try: tamamo.Session(timeout=5).close()
    except tamamo.TLSClientError as exc: pytest.skip(f"native library unavailable: {exc}")


def test_echo_flow_observes_a_linux_syn(native, echo_server):
    url = echo_server(lambda conn: LINUX)
    report = tcp_fingerprint("chrome_160", echo_url=url, trust_env=False)
    assert report["basis"] == "observed" and report["observed"]["source"] == "syn_echo"
    assert report["observed"]["ja4t"] == "64240_2-4-8-1-3_1460_7"
    assert "Windows NT" in report["observed"]["user_agent"]  # what the profile claims
    assert report["verdict"] == "differs" and report["route"]["proxy"] is None
    assert any("2-4-8-1-3 is Linux's" in item for item in report["advice"])
    text = format_report(report)
    assert "target saw" in text and "Verdict: differs (observed)" in text


def test_echo_flow_match(native, echo_server):
    session = tamamo.Session(client_identifier="safari_ios_27_2", trust_env=False)
    with session:
        report = tcp_fingerprint(session, echo_url=echo_server(lambda conn: MACOS))
    assert report["claimed_os"] == "ios" and report["verdict"] == "match" and report["basis"] == "observed"
    assert report["explanation"].startswith("The SYN the echo server saw fits iOS")


class _Canned(BaseHTTPRequestHandler):
    body = b"{}"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args):
        pass


@pytest.mark.parametrize("body, outcome", [
    ((FIXTURES / "zardaxt_classify.json").read_bytes(), "64240_2-4-8-1-3_1460_9"),
    (b"not json", "not JSON"),
    (b'{"x": 1}', "no known format"),
])
def test_echo_flow_other_replies(native, body, outcome):
    handler = type("Handler", (_Canned,), {"body": body})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/classify?detail=1"
    try:
        if outcome.startswith("64240"):
            report = tcp_fingerprint("chrome_160", echo_url=url, trust_env=False)
            assert report["observed"]["ja4t"] == outcome and report["observed"]["classifier"]["os"] == "Linux"
            mss = next(c for c in report["checks"] if c["field"] == "mss")
            assert mss["verdict"] == "match" and mss["kind"] == "path"
        else:
            with pytest.raises(ValueError, match=outcome):
                tcp_fingerprint("chrome_160", echo_url=url, trust_env=False)
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# documentation
# ---------------------------------------------------------------------------

def test_docs_call_tcp_fingerprint_with_its_signature():
    import ast
    import inspect
    import re
    signature = inspect.signature(tcp_fingerprint)
    kinds = {name: p.kind for name, p in signature.parameters.items()}
    assert kinds["profile"] is inspect.Parameter.POSITIONAL_ONLY
    assert kinds["echo_url"] is inspect.Parameter.KEYWORD_ONLY
    assert "tcp_fingerprint(profile=None, /, *, echo_url=None, **options)" in \
        (ROOT / "docs" / "diagnostics.md").read_text(encoding="utf-8")
    allowed = {"echo_url", *tamamo._SESSION_OPTIONS}
    calls = 0
    for doc in sorted((ROOT / "docs").glob("*.md")) + [ROOT / "README.md"]:
        for block in re.findall(r"```python\n(.*?)```", doc.read_text(encoding="utf-8"), re.S):
            if "tcp_fingerprint(" not in block or "/, *" in block: continue
            for node in ast.walk(ast.parse(block)):
                if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", None)) == \
                        "tcp_fingerprint":
                    calls += 1
                    assert len(node.args) <= 1, f"{doc.name}: profile is the only positional argument"
                    assert {k.arg for k in node.keywords} <= allowed, f"{doc.name}: {ast.unparse(node)}"
    assert calls >= 2
