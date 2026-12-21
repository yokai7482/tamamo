"""TCP/IP (SYN) fingerprint: parser, JA4T, expected values per OS, and the profile check.

tamamo shapes TLS and HTTP. The TCP SYN a server sees comes from the host's network stack,
or from the proxy / VPN exit that opens the connection to the server. Passive
fingerprinting (FoxIO JA4T, p0f, Zardaxt) can compare that SYN with the OS the
User-Agent claims. This module reports how the two line up. It does not change the SYN.

* :func:`parse_syn`: decode a raw IPv4/IPv6 + TCP SYN (as Linux ``TCP_SAVED_SYN``
  returns it) into its fingerprint fields, JA4T and a p0f-style signature.
* :data:`TCP_SIGNATURES`: what each OS family sends, with the source of every value.
* :func:`profile_os_family`: the OS family a profile claims.
* :func:`tcp_fingerprint`: the profile's OS against what the target sees (observed through
  an echo server, or expected from this host).

The parser and the tables use the standard library only: ``scripts/syn_echo.py`` loads
this file by path on a server where tamamo is not installed. Only :func:`tcp_fingerprint`
and :func:`profile_os_family` import tamamo, inside the functions.
"""
from __future__ import annotations

import ipaddress
import os
import struct
import subprocess
import sys
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

ECHO_FORMAT = "tamamo.syn-echo"
ECHO_VERSION = 1


class SynParseError(ValueError):
    """The bytes are not a well-formed IPv4/IPv6 TCP SYN."""


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------

_OPTION_NAMES = {0: "eol", 1: "nop", 2: "mss", 3: "ws", 4: "sok", 5: "sack", 8: "ts"}
_OPTION_LENGTHS = {2: 4, 3: 3, 4: 2, 8: 10}  # the lengths a valid option of these kinds has
# p0f v3 prints its quirks in this order (fp_tcp.c dump_sig()), each at most once
_QUIRK_ORDER = ("df", "id+", "id-", "ecn", "0+", "flow", "seq-", "ack+", "ack-", "uptr+", "urgf+", "pushf+",
                "ts1-", "ts2+", "opt+", "exws", "bad")
_MAX_TCP_OPT = 24  # p0f's limit on the options it reads
_TCP_FLAGS = ((0x100, "AE"), (0x80, "CWR"), (0x40, "ECE"), (0x20, "URG"), (0x10, "ACK"),
              (0x08, "PSH"), (0x04, "RST"), (0x02, "SYN"), (0x01, "FIN"))
_IPV6_EXTENSIONS = {0, 43, 60, 44, 51}  # hop-by-hop, routing, destination options, fragment, AH


def initial_ttl(ttl: int) -> int:
    """The initial TTL a sender most likely used: the smallest of 32, 64, 128 and 255 that
    is not below the observed TTL (each router on the path lowers it by one). Raises
    ``ValueError`` when ``ttl`` is not an integer from 0 to 255."""
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 0 <= ttl <= 255:
        raise ValueError(f"a TTL is an integer from 0 to 255, not {ttl!r}")
    return next(start for start in (32, 64, 128, 255) if ttl <= start)


def ja4t(window: int, options: Sequence[int], mss: int | None, wscale: int | None) -> str:
    """FoxIO JA4T (and JA4TS, the same format on a SYN-ACK):
    ``<window>_<option kinds in wire order, joined by '->_<MSS>_<window scale>``.

    As FoxIO's Zeek script and Wireshark dissector print it: the MSS with at least two
    digits, a missing MSS or option list as ``00``, a window scale of 0 or none as ``00``.
    ``options`` are the kinds :func:`parse_syn` lists: the zero padding after
    End-of-Option-List counts as kind 0, as in FoxIO's macOS/iOS value ``...-8-4-0-0``.
    Zeek emits no JA4T for a window of 0; this function still returns one."""
    kinds = "-".join(str(kind) for kind in options) or "00"
    return f"{window}_{kinds}_{mss or 0:02d}_{wscale if wscale else '00'}"


def _ecnSetup(flags: int) -> str:
    """The ECN negotiation a SYN asks for: RFC 3168 sets ECE and CWR; Accurate ECN
    (RFC 9768) sets AE, CWR and ECE."""
    bits = flags & 0x1C0
    if bits == 0: return "none"
    if bits == 0xC0: return "classic"
    if bits == 0x1C0: return "accecn"
    return "other"


def _address(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


def _p0fWindow(window: int, mss: int, tsval: int | None, version: int, headers: int) -> str:
    """The window of a p0f raw signature: ``mss*N`` or ``mtu*N`` when p0f's
    detect_win_multi() finds the window a multiple of the MSS or of an MTU, else the
    number. ``headers``: the IP and TCP headers of this packet, options included."""
    if window and mss >= 100:
        tries = [(mss, "mss")]
        if tsval: tries.append((mss - 12, "mss"))
        tries += [(1460, "mss"), (1448, "mss")]
        if version == 6: tries += [(1440, "mss"), (1428, "mss")]
        tries += [(mss + 40, "mtu"), (mss + headers, "mtu")]
        if version == 6: tries.append((mss + 60, "mtu"))
        tries.append((1500, "mtu"))
        for divisor, unit in tries:
            if divisor and window % divisor == 0: return f"{unit}*{window // divisor}"
    return str(window)


def parse_syn(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """Fingerprint fields of a raw TCP SYN (or SYN-ACK): the IP header followed by the TCP
    header, as Linux ``getsockopt(IPPROTO_TCP, TCP_SAVED_SYN)`` returns it. Raises
    :class:`SynParseError` (a ``ValueError``) when the bytes are not one.

    Keys: ``ip_version``, ``src``/``dst``/``src_port``/``dst_port``, ``ttl`` (the hop limit
    for IPv6), ``initial_ttl``, ``hops``, ``df``/``ip_id`` (IPv4; ``None`` for IPv6),
    ``flow_label`` (IPv6), ``ip_ecn``, ``tcp_flags``, ``ecn_setup`` (``none`` / ``classic`` /
    ``accecn`` / ``other``), ``window``, ``options`` (kinds in wire order), ``mss``,
    ``wscale``, ``sack_permitted``, ``timestamps``, ``tsval``/``tsecr``, ``layout``
    (p0f style: ``mss,nop,ws,nop,nop,sok``), ``quirks`` (p0f names), ``p0f`` (a p0f v3
    raw signature), ``ja4t`` (``ja4ts`` on a SYN-ACK)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"parse_syn() takes bytes, not {type(data).__name__}")
    data = bytes(data)
    if len(data) < 20: raise SynParseError(f"too short for an IP header: {len(data)} bytes")
    version = data[0] >> 4
    out: dict[str, Any] = {"ip_version": version}
    quirks: set[str] = set()
    if version == 4:
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or ihl > len(data): raise SynParseError(f"bad IPv4 header length {ihl}")
        tos, total, ipId, frag, ttl, proto = struct.unpack("!xBHHHBB", data[:10])
        if proto != 6: raise SynParseError(f"IPv4 protocol {proto} is not TCP (6)")
        if frag & 0x3FFF: raise SynParseError("an IPv4 fragment, not a whole SYN")
        end = min(total, len(data)) if total >= ihl else len(data)
        df = bool(frag & 0x4000)
        out.update(src=_address(data[12:16]), dst=_address(data[16:20]), ttl=ttl, df=df, ip_id=ipId,
                   ip_ecn=tos & 3, dscp=tos >> 2, ip_options_length=ihl - 20, flow_label=None)
        if df: quirks.add("df")
        if df and ipId: quirks.add("id+")
        if not df and not ipId: quirks.add("id-")
        if frag & 0x8000: quirks.add("0+")
        offset = ihl
    elif version == 6:
        if len(data) < 40: raise SynParseError(f"too short for an IPv6 header: {len(data)} bytes")
        first, payload, nextHeader, hopLimit = struct.unpack("!IHBB", data[:8])
        tclass, flow = (first >> 20) & 0xFF, first & 0xFFFFF
        out.update(src=_address(data[8:24]), dst=_address(data[24:40]), ttl=hopLimit, df=None, ip_id=None,
                   ip_ecn=tclass & 3, dscp=tclass >> 2, ip_options_length=0, flow_label=flow)
        if flow: quirks.add("flow")
        offset, end = 40, min(40 + payload, len(data)) if payload else len(data)
        while nextHeader in _IPV6_EXTENSIONS:
            if offset + 8 > end: raise SynParseError("truncated IPv6 extension header")
            if nextHeader == 44:
                if struct.unpack("!H", data[offset + 2:offset + 4])[0] & 0xFFF9:
                    raise SynParseError("an IPv6 fragment, not a whole SYN")
                size = 8
            elif nextHeader == 51: size = (data[offset + 1] + 2) * 4
            else: size = (data[offset + 1] + 1) * 8
            out["ip_options_length"] += size
            nextHeader, offset = data[offset], offset + size
        if nextHeader != 6: raise SynParseError(f"IPv6 next header {nextHeader} is not TCP (6)")
    else:
        raise SynParseError(f"IP version {version} (expected 4 or 6)")
    if out["ip_ecn"]: quirks.add("ecn")
    ttl = out["ttl"]
    out["initial_ttl"] = initial_ttl(ttl)
    out["hops"] = out["initial_ttl"] - ttl

    tcp = data[offset:end]
    if len(tcp) < 20: raise SynParseError(f"too short for a TCP header: {len(tcp)} bytes")
    srcPort, dstPort, seq, ack, offFlags, window, _checksum, urgent = struct.unpack("!HHIIHHHH", tcp[:20])
    doff, flags = (offFlags >> 12) * 4, offFlags & 0x1FF
    if doff < 20 or doff > len(tcp): raise SynParseError(f"bad TCP data offset {doff}")
    if not flags & 0x02: raise SynParseError("the TCP SYN flag is not set")
    if flags & 0x05: raise SynParseError("a SYN with RST or FIN set")
    synAck = bool(flags & 0x10)
    # p0f: ECE, CWR or AE (the former NS) is "ecn"; the TCP reserved bits are no quirk
    if flags & 0x1C0: quirks.add("ecn")
    if not seq: quirks.add("seq-")
    if ack and not synAck: quirks.add("ack+")
    if synAck and not ack: quirks.add("ack-")
    if flags & 0x20: quirks.add("urgf+")
    elif urgent: quirks.add("uptr+")
    if flags & 0x08: quirks.add("pushf+")

    # The options, read as p0f reads them (process.c): MSS, window scale, SACK permitted and
    # timestamps have a fixed size whatever their length byte says (a wrong one is "bad");
    # SACK takes 10-34 bytes, any other option 2-40; a truncated option ends the list as
    # "bad". The SYN is still fingerprinted.
    kinds: list[int] = []
    names: list[str] = []
    mss = wscale = tsval = tsecr = None
    sack = bad = False
    raw, pos, count = tcp[20:doff], 0, 0
    while pos < len(raw) and count < _MAX_TCP_OPT:
        kind = raw[pos]
        pos, count = pos + 1, count + 1
        if kind == 0:
            # JA4T counts the zero padding after End-of-Option-List as kind 0 (FoxIO's
            # macOS/iOS value ends in -0-0) up to the first nonzero byte, where FoxIO's
            # Zeek script stops too; p0f counts all of it (eol+N) and flags a nonzero byte.
            rest = raw[pos:]
            zeros = len(rest) - len(rest.lstrip(b"\0"))
            kinds.extend([0] * (1 + zeros))
            names.append(f"eol+{len(rest)}")
            if zeros < len(rest): quirks.add("opt+")
            pos = len(raw)
            break
        kinds.append(kind)
        names.append(_OPTION_NAMES.get(kind, f"?{kind}"))
        if kind == 1: continue
        fixed = _OPTION_LENGTHS.get(kind)
        if fixed:
            if pos + fixed - 1 > len(raw):
                bad = True
                break
            if raw[pos] != fixed: quirks.add("bad")
            body = raw[pos + 1:pos + fixed - 1]
            pos += fixed - 1
            if kind == 2: mss = struct.unpack("!H", body)[0]
            elif kind == 3:
                wscale = body[0]
                if wscale > 14: quirks.add("exws")
            elif kind == 4: sack = True
            else:
                tsval, tsecr = struct.unpack("!II", body)
                if not tsval: quirks.add("ts1-")
                if tsecr and not synAck: quirks.add("ts2+")
            continue
        low, high = (10, 34) if kind == 5 else (2, 40)
        if pos >= len(raw) or not low <= raw[pos] <= high or pos - 1 + raw[pos] > len(raw):
            bad = True
            break
        pos += raw[pos] - 1
    if bad or pos != len(raw): quirks.add("bad")

    payload = len(tcp) - doff
    out.update(src_port=srcPort, dst_port=dstPort, syn_ack=synAck,
               tcp_flags=[name for bit, name in _TCP_FLAGS if flags & bit], tcp_flags_value=flags,
               ecn_setup=_ecnSetup(flags), seq=seq, ack=ack, window=window, options=kinds, mss=mss,
               wscale=wscale, sack_permitted=sack, timestamps=tsval is not None, tsval=tsval, tsecr=tsecr,
               layout=",".join(names), payload_length=payload, quirks=[q for q in _QUIRK_ORDER if q in quirks])
    size = _p0fWindow(window, mss or 0, tsval, version, offset + doff)
    out["p0f"] = (f"{version}:{ttl}+{out['hops'] if out['hops'] <= 35 else '?'}:{out['ip_options_length']}:"
                  f"{mss or 0}:{size},{wscale or 0}:{out['layout']}:{','.join(out['quirks'])}:"
                  f"{'+' if payload else '0'}")
    out["ja4ts" if synAck else "ja4t"] = ja4t(window, kinds, mss, wscale)
    return out


# ---------------------------------------------------------------------------
# echo server documents
# ---------------------------------------------------------------------------

_ZARDAXT_KINDS = {"M": 2, "N": 1, "W": 3, "S": 4, "T": 8, "E": 0}


def _number(fp: Mapping[str, Any], key: str, high: int, required: bool = False) -> int | None:
    """``fp[key]`` as an integer from 0 to ``high``: an int or a string of digits (some
    classifiers send numbers as strings). ``None`` when absent and not ``required``;
    ``ValueError`` naming the field otherwise."""
    value = fp.get(key)
    if value is None or value == "":
        if required: raise ValueError(f"the classifier's reply has no {key}")
        return None
    if isinstance(value, str) and value.strip().isdigit(): value = int(value.strip())
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= high:
        raise ValueError(f"the classifier's {key} is not an integer from 0 to {high}: {value!r}")
    return value


def _text(value: Any, what: str) -> str | None:
    if value is None or isinstance(value, str): return value
    raise ValueError(f"the echo reply's {what} is not a string: {value!r}")


def _fromZardaxt(fp: Mapping[str, Any]) -> dict[str, Any]:
    """The fields of a Zardaxt ``fp`` object (tcpip.incolumitas.com/classify?detail=1),
    which reports the parsed SYN, not its bytes. Its option string is
    ``M1460,S,T,N,W9,``; ``U<kind>`` is an option it does not name. MSS and window scale
    come from ``tcp_mss`` / ``tcp_window_scaling``, else from the option string. Raises
    ``ValueError`` on a field of the wrong type or range."""
    options = fp.get("tcp_options")
    if not isinstance(options, str): raise ValueError(f"the classifier's tcp_options is not a string: {options!r}")
    kinds: list[int] = []
    names: list[str] = []
    optionMss = optionScale = None
    for item in options.split(","):
        if not item: continue
        letter, value = item[0], item[1:]
        if letter == "U" and value.isdigit() and int(value) <= 255:
            kinds.append(int(value))
            names.append(_OPTION_NAMES.get(int(value), f"?{value}"))
        elif letter in _ZARDAXT_KINDS and (not value or (letter in "MW" and value.isdigit())):
            kinds.append(_ZARDAXT_KINDS[letter])
            names.append(_OPTION_NAMES[_ZARDAXT_KINDS[letter]])
            if letter == "M" and value: optionMss = int(value)
            if letter == "W" and value: optionScale = int(value)
        else: raise ValueError(f"unknown option {item!r} in the classifier's tcp_options")
    ttl = _number(fp, "ip_ttl", 255, required=True)
    window = _number(fp, "tcp_window_size", 65535, required=True)
    flags = _number(fp, "tcp_flags", 0x1FF) or 0
    tos = _number(fp, "ip_tos", 255) or 0
    mss = _number(fp, "tcp_mss", 65535)
    wscale = _number(fp, "tcp_window_scaling", 255)
    if mss is None and optionMss is not None and optionMss <= 65535: mss = optionMss
    if wscale is None and optionScale is not None and optionScale <= 255: wscale = optionScale
    version = _number(fp, "ip_version", 6) or 4
    if version not in (4, 6): raise ValueError(f"the classifier's ip_version is {version}, not 4 or 6")
    df = fp.get("ip_df")
    if df is not None and not isinstance(df, bool) and df not in (0, 1, "0", "1"):
        raise ValueError(f"the classifier's ip_df is not 0 or 1: {df!r}")
    timestamps = 8 in kinds
    v4 = version == 4
    assert ttl is not None and window is not None
    return {"ip_version": version, "src": _text(fp.get("src_ip"), "src_ip"),
            "src_port": _number(fp, "src_port", 65535), "dst": _text(fp.get("dst_ip"), "dst_ip"),
            "dst_port": _number(fp, "dst_port", 65535), "ttl": ttl, "initial_ttl": initial_ttl(ttl),
            "hops": initial_ttl(ttl) - ttl, "df": (df not in (None, 0, "0", False)) if v4 else None,
            "ip_id": _number(fp, "ip_id", 65535) if v4 else None, "ip_ecn": tos & 3,
            "tcp_flags": [name for bit, name in _TCP_FLAGS if flags & bit], "tcp_flags_value": flags,
            "ecn_setup": _ecnSetup(flags), "window": window, "options": kinds, "mss": mss, "wscale": wscale,
            "sack_permitted": 4 in kinds, "timestamps": timestamps,
            "tsval": _number(fp, "tcp_timestamp", 0xFFFFFFFF) if timestamps else None,
            "tsecr": _number(fp, "tcp_timestamp_echo_reply", 0xFFFFFFFF) if timestamps else None,
            "layout": ",".join(names), "ja4t": ja4t(window, kinds, mss, wscale)}


def observed_syn(document: Any) -> dict[str, Any]:
    """The SYN an echo server saw, from its JSON reply: tamamo's ``scripts/syn_echo.py``
    (``{"format": "tamamo.syn-echo", ...}``; its ``syn_hex`` is parsed again here) or
    Zardaxt's ``/classify?detail=1``. Adds ``source`` and, when the server reports them,
    ``client``, ``user_agent`` and ``classifier``. Raises ``ValueError`` for any other
    reply, and for a reply with a field of the wrong type or range."""
    if not isinstance(document, Mapping): raise ValueError("the echo reply is not a JSON object")
    if document.get("format") == ECHO_FORMAT:
        synHex = document.get("syn_hex")
        if not synHex:
            error = document.get("error")
            raise ValueError(f"the echo server saw no SYN: {error if isinstance(error, str) and error else 'no syn_hex in its reply'}")
        if not isinstance(synHex, str): raise ValueError(f"the echo reply's syn_hex is not a string: {synHex!r}")
        try: raw = bytes.fromhex(synHex)
        except ValueError: raise ValueError("the echo reply's syn_hex is not hexadecimal") from None
        out = parse_syn(raw)
        out.update(source="syn_echo", client=_text(document.get("client"), "client"),
                   user_agent=_text(document.get("user_agent"), "user_agent"))
        return out
    fp = document.get("fp")
    if isinstance(fp, Mapping) and "tcp_options" in fp:
        out = _fromZardaxt(fp)
        details = document.get("details") if isinstance(document.get("details"), Mapping) else {}
        out.update(source="zardaxt", client=_text(details.get("client_ip"), "client_ip"),
                   classifier={"os": details.get("os_highest_class"), "scores": document.get("avg_score_os_class")})
        return out
    raise ValueError("the echo reply is in no known format: expected tamamo's syn_echo JSON "
                     f"(format {ECHO_FORMAT!r}) or Zardaxt's /classify?detail=1")


# ---------------------------------------------------------------------------
# expected values per OS family
# ---------------------------------------------------------------------------

SOURCES = {
    "foxio": "FoxIO JA4+ README, JA4T example (github.com/FoxIO-LLC/ja4)",
    "foxio_blog": "FoxIO blog 'JA4T: TCP Fingerprinting' (2024)",
    "zardaxt": "Zardaxt database dated 2026-09-21 (github.com/NikolaiT/zardaxt), share of sessions",
    "p0f": "p0f v3 p0f.fp (lcamtuf.coredump.cx/p0f3)",
    "linux": "Linux net/ipv4/tcp_output.c: tcp_options_write(), tcp_select_initial_window()",
    "microsoft": "Microsoft docs, IPPROTO_TCP socket options: TCP timestamps are off by default",
}

#: Expected SYN per OS family. ``layouts`` are JA4T option lists; ``wscale``/``window`` the
#: values seen in practice; ``ecn_setup`` the values a SYN of the family carries. Window
#: and MSS also depend on the path (MSS 1460 = Ethernet MTU 1500).
TCP_SIGNATURES: dict[str, dict[str, Any]] = {
    "windows": {
        "initial_ttl": 128, "df": True, "ip_id": "nonzero", "timestamps": False, "sack_permitted": True,
        "ecn_setup": ("none",), "layouts": ("2-1-3-1-1-4",), "wscale": (8,), "window": (64240, 65535, 62727),
        "p0f_layout": "mss,nop,ws,nop,nop,sok",
        "variants": (
            {"ja4t": "64240_2-1-3-1-1-4_1460_8", "note": "Windows 11 on Ethernet", "source": "foxio"},
            {"ja4t": "62727_2-1-3-1-1-4_1460_8", "note": "Windows Server 2022 on AWS: 7 x 8961, the MSS of its "
             "jumbo-frame interface (MTU 9001); the path clamps the MSS to 1460", "source": "foxio_blog"},
            {"ja4t": "65535_2-1-3-1-1-4_1460_8", "note": "58% of Windows sessions (64240: 22%); this layout "
             "in 82%", "source": "zardaxt"},
        ),
        "notes": "No TCP timestamps (off by default). ECN on the SYN in about 1% of sessions.",
    },
    "macos": {
        "initial_ttl": 64, "df": True, "ip_id": "zero", "timestamps": True, "sack_permitted": True,
        "ecn_setup": ("classic", "none"), "layouts": ("2-1-3-1-1-8-4-0-0",), "wscale": (6, 5),
        "window": (65535,), "p0f_layout": "mss,nop,ws,nop,nop,ts,sok,eol+1",
        "variants": (
            {"ja4t": "65535_2-1-3-1-1-8-4-0-0_1460_6", "note": "macOS and iOS, all versions", "source": "foxio_blog"},
            {"ja4t": "65535_2-1-3-1-1-8-4-0-0_1460_5", "note": "7% of macOS sessions (wscale 6: 87%)",
             "source": "zardaxt"},
        ),
        "notes": "IP ID 0 in 92% of sessions; ECE+CWR (ECN) on the SYN in 66%.",
    },
    "ios": {
        "initial_ttl": 64, "df": True, "ip_id": "zero", "timestamps": True, "sack_permitted": True,
        "ecn_setup": ("classic", "none"), "layouts": ("2-1-3-1-1-8-4-0-0",), "wscale": (6, 5),
        "window": (65535,), "p0f_layout": "mss,nop,ws,nop,nop,ts,sok,eol+1",
        "variants": (
            {"ja4t": "65535_2-1-3-1-1-8-4-0-0_1460_6", "note": "macOS and iOS, all versions", "source": "foxio_blog"},
            {"ja4t": "65535_2-1-3-1-1-8-4-0-0_1460_5", "note": "12% of iOS sessions (wscale 6: 87%)",
             "source": "zardaxt"},
        ),
        "notes": "IP ID 0 in 98% of sessions; ECE+CWR (ECN) on the SYN in 75%. Cellular paths lower the MSS.",
    },
    "linux": {
        "initial_ttl": 64, "df": True, "ip_id": "nonzero", "timestamps": True, "sack_permitted": True,
        "ecn_setup": ("none",), "layouts": ("2-4-8-1-3",), "wscale": (7, 8, 9, 10),
        "window": (64240, 65535), "p0f_layout": "mss,sok,ts,nop,ws",
        "variants": (
            {"ja4t": "64240_2-4-8-1-3_1460_7", "note": "Linux up to 6.15 (tcp_rmem max 6 MB); window 64240 = half "
             "of the stock tcp_rmem default 131072, rounded down to the MSS", "source": "foxio_blog"},
            {"ja4t": "64240_2-4-8-1-3_1460_10", "note": "Linux 6.16 and later with 4 GB of RAM or more "
             "(tcp_rmem max scales with RAM)", "source": "linux"},
            {"ja4t": "65535_2-4-8-1-3_1460_9", "note": "window 65535 in 95% of Linux sessions (64240: 4%), "
             "a tcp_rmem default above 131072; with it wscale 9 in 41% (8: 28%, 10: 23%)", "source": "zardaxt"},
        ),
        "notes": "The kernel fixes the option order; with timestamps off it is 2-1-1-4-1-3. "
                 "Window scale = log2(max(tcp_rmem max, rmem_max)) - 15; the SYN window = min(tcp_rmem default / 2 "
                 "rounded down to the MSS, 65535).",
    },
    "android": {
        "initial_ttl": 64, "df": True, "ip_id": "nonzero", "timestamps": True, "sack_permitted": True,
        "ecn_setup": ("none",), "layouts": ("2-4-8-1-3",), "wscale": (7, 8, 9, 10, 11, 12),
        "window": (65535, 64240, 42600), "p0f_layout": "mss,sok,ts,nop,ws",
        "variants": (
            {"ja4t": "42600_2-4-8-1-3_1460_12", "note": "Android 12", "source": "foxio_blog"},
            {"ja4t": "65535_2-4-8-1-3_1460_9", "note": "Android 13", "source": "foxio_blog"},
        ),
        "notes": "A Linux kernel: the layout is Linux's. Android sets tcp_rmem per network, so the window "
                 "scale varies (9-10 typical on Android 14-16; not confirmed by a published capture).",
    },
}
OS_FAMILIES = tuple(TCP_SIGNATURES)

#: The SYN that ``tcp_syn=`` sends per family (native/tcpsyn.go synTargets): the family's
#: option layout, initial TTL, IP ID and timestamps, a window scale of its range (never
#: above the kernel's: a lower one only makes the server count less window than there is),
#: and a SYN window: ``"kept"`` (the kernel's), ``"mss"`` (the largest multiple of the MSS
#: up to 65535) or a number. MSS and the timestamp values stay the kernel's; ECN on the SYN
#: is removed unless ``ecn_kept`` (Apple sends it, the others do not).
SYN_TARGETS: dict[str, dict[str, Any]] = {
    "windows": {"initial_ttl": 128, "options": "2-1-3-1-1-4", "wscale": 8, "window": "kept", "timestamps": False,
                "ip_id": "nonzero", "ecn_kept": False},
    "macos": {"initial_ttl": 64, "options": "2-1-3-1-1-8-4-0-0", "wscale": 6, "window": 65535, "timestamps": True,
              "ip_id": "zero", "ecn_kept": True},
    "ios": {"initial_ttl": 64, "options": "2-1-3-1-1-8-4-0-0", "wscale": 6, "window": 65535, "timestamps": True,
            "ip_id": "zero", "ecn_kept": True},
    "linux": {"initial_ttl": 64, "options": "2-4-8-1-3", "wscale": 7, "window": "mss", "timestamps": True,
              "ip_id": "nonzero", "ecn_kept": False},
    "android": {"initial_ttl": 64, "options": "2-4-8-1-3", "wscale": 8, "window": 65535, "timestamps": True,
                "ip_id": "nonzero", "ecn_kept": False},
}


def syn_expected(family: str, host: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The SYN ``tcp_syn=family`` sends on Ethernet (MSS 1460), in the shape of
    :func:`host_stack`'s ``expected``. ``host``: :func:`host_stack` (the kernel's window
    and ECN, which the rewrite may keep)."""
    target, kernel = SYN_TARGETS[family], (host or {}).get("expected") or {}
    window = target["window"]
    if window == "kept": window = kernel.get("window") or 64240
    elif window == "mss": window = 65535 // 1460 * 1460
    layout = [int(kind) for kind in target["options"].split("-")]
    return {"initial_ttl": target["initial_ttl"], "df": True, "ip_id": target["ip_id"], "options": target["options"],
            "wscale": target["wscale"], "window": window, "mss": 1460, "timestamps": target["timestamps"],
            "sack_permitted": True, "ecn_setup": kernel.get("ecn_setup") if target["ecn_kept"] else "none",
            "ja4t": ja4t(window, layout, 1460, target["wscale"])}


def profile_os_family(profile: str | None = None, client_os: str | None = None) -> dict[str, Any]:
    """The OS family a profile claims: ``{"os": ..., "note": ...}``. The family is the
    profile's ``client_os`` (``tamamo.profiles.validate_os``): the OS of its User-Agent and
    client hints. ``note`` says when the TCP stack the server sees cannot be that OS's."""
    from .profiles import validate, validate_os
    name = validate(profile)
    family = validate_os(client_os, name)
    note = None
    if name.startswith("tor_"):
        note = (f"{name} is a Tor Browser fingerprint with a Windows User-Agent. Through Tor (a socks5h:// "
                "proxy to a Tor client) the target sees the SYN of the Tor exit relay, not this host's; "
                "without that proxy it sees this host's SYN, as for any other profile.")
    elif name == "cloudscraper":
        note = "cloudscraper's own User-Agent varies; tamamo's profile sends a Windows desktop identity."
    return {"os": family, "note": note}


# ---------------------------------------------------------------------------
# this host
# ---------------------------------------------------------------------------

def _run(command: Sequence[str], timeout: float = 5) -> str | None:
    """The standard output of ``command`` (an absolute path: a bare name would be looked up
    in the current directory first on Windows), or ``None`` when it fails."""
    try:
        done = subprocess.run(list(command), capture_output=True, text=True, timeout=timeout,
                              stdin=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError, ValueError): return None
    return done.stdout if done.returncode == 0 else None


def _system32(name: str) -> str:
    return os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", name)


def _readInt(path: str) -> list[int] | None:
    try:
        with open(path, encoding="ascii") as f: return [int(x) for x in f.read().split()]
    except (OSError, ValueError): return None


# netsh prints English labels only on an English system; Get-NetTCPSetting's property
# names and enum values are not localized.
_NETSH_LABELS = {"rfc 1323 timestamps": "timestamps", "ecn capability": "ecn",
                 "receive window auto-tuning level": "autotuning"}
_POWERSHELL_SCRIPT = ("$s = Get-NetTCPSetting -SettingName Internet -ErrorAction Stop; "
                      "'timestamps=' + $s.Timestamps; 'ecn=' + $s.EcnCapability; "
                      "'autotuning=' + $s.AutoTuningLevelLocal")
_AUTOTUNING = {"normal", "disabled", "highlyrestricted", "restricted", "experimental"}


def _onOff(value: str) -> bool | None:
    """``enabled`` / ``disabled``; any other value (``allowed``, ``default``, a localized
    word) stays unknown."""
    return {"enabled": True, "disabled": False}.get(value.strip().lower())


def _windowsSettings() -> dict[str, Any]:
    """Timestamps, ECN, the receive window auto-tuning level and the default TTL of
    Windows' TCP stack, read without administrator rights: ``netsh int tcp show global``
    (the active state) when its labels are the English ones, the registry's Tcp1323Opts
    (bit 1 = timestamps on) when it is set, then ``Get-NetTCPSetting -SettingName Internet``
    (property names are not localized). A value no reader could get stays ``None``, and
    ``unknown`` says why: it never falls back to the stock Windows default."""
    settings: dict[str, Any] = {"timestamps": None, "ecn": None, "autotuning": None, "default_ttl": 128,
                                "source": [], "unknown": None}
    raw: dict[str, str] = {}
    text = _run([_system32("netsh.exe"), "interface", "tcp", "show", "global"])
    if text:
        for line in text.splitlines():
            key, _, value = line.partition(":")
            name = _NETSH_LABELS.get(key.strip().lower())
            if name: raw[name] = value.strip().lower()
        if raw: settings["source"].append("netsh int tcp show global")
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters") as key:
            for name in ("DefaultTTL", "Tcp1323Opts"):
                try: value = winreg.QueryValueEx(key, name)[0]
                except OSError: continue
                if name == "DefaultTTL" and isinstance(value, int) and 0 < value < 256:
                    settings["default_ttl"] = value
                    settings["source"].append("registry DefaultTTL")
                elif name == "Tcp1323Opts" and "timestamps" not in raw and isinstance(value, int):
                    raw["timestamps"] = "enabled" if value & 2 else "disabled"
                    settings["source"].append("registry Tcp1323Opts")
    except (ImportError, OSError): pass
    if not {"timestamps", "autotuning"} <= raw.keys():
        script = _run([_system32(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-NonInteractive",
                       "-Command", _POWERSHELL_SCRIPT], timeout=15)
        found = False
        for line in (script or "").splitlines():
            key, _, value = line.partition("=")
            if key in ("timestamps", "ecn", "autotuning") and value.strip():
                found = True
                raw.setdefault(key, value.strip().lower())
        if found: settings["source"].append("Get-NetTCPSetting")
    settings["timestamps"] = _onOff(raw.get("timestamps", ""))
    settings["ecn"] = _onOff(raw.get("ecn", ""))
    if raw.get("autotuning") in _AUTOTUNING: settings["autotuning"] = raw["autotuning"]
    if settings["timestamps"] is None:
        settings["unknown"] = (f"the TCP timestamps setting reads {raw['timestamps']!r}, which is neither enabled "
                               "nor disabled" if raw.get("timestamps") else
                               "the TCP timestamps setting could not be read (netsh labels not recognized, "
                               "no Tcp1323Opts in the registry, Get-NetTCPSetting failed)")
    return settings


def _linuxSettings() -> dict[str, Any]:
    base = "/proc/sys/net/ipv4/"
    values = {name: _readInt(base + name) for name in
              ("tcp_timestamps", "tcp_sack", "tcp_window_scaling", "tcp_rmem", "ip_default_ttl", "tcp_ecn")}
    rmemMax = _readInt("/proc/sys/net/core/rmem_max")
    first = {name: (value[0] if value else None) for name, value in values.items()}
    rmem = values["tcp_rmem"] or []
    ecnSetup = _LINUX_ECN.get(first["tcp_ecn"]) if first["tcp_ecn"] is not None else None
    return {"timestamps": None if first["tcp_timestamps"] is None else first["tcp_timestamps"] != 0,
            "sack": None if first["tcp_sack"] is None else first["tcp_sack"] != 0,
            "window_scaling": None if first["tcp_window_scaling"] is None else first["tcp_window_scaling"] != 0,
            "tcp_rmem_default": rmem[1] if len(rmem) == 3 else None,
            "tcp_rmem_max": rmem[-1] if rmem else None,
            "rmem_max": rmemMax[0] if rmemMax else None, "default_ttl": first["ip_default_ttl"] or 64,
            "ecn": None if ecnSetup is None else ecnSetup != "none", "ecn_setup": ecnSetup,
            "source": ["/proc/sys/net"]}


#: net.ipv4.tcp_ecn -> what an outgoing SYN asks for (Documentation/networking/ip-sysctl.rst:
#: 0 no ECN, 1 ECN, 2 none out (the default), 3 AccECN, 4 ECN, 5 none out). Other values: unknown.
_LINUX_ECN = {0: "none", 1: "classic", 2: "none", 3: "accecn", 4: "classic", 5: "none"}


def _linuxWindow(rmemDefault: int | None, mss: int = 1460) -> int | None:
    """The window of a Linux SYN: tcp_connect_init() offers tcp_full_space(), the default
    receive buffer (tcp_rmem[1]) times the default scaling ratio (one half);
    tcp_select_initial_window() rounds it down to a multiple of the MSS, and the SYN
    carries at most 65535 (__tcp_transmit_skb(): min(rcv_wnd, 65535)). The stock tcp_rmem[1]
    131072 gives 64240 with MSS 1460; a distribution that raises it gives 65535. ``None``
    when tcp_rmem could not be read."""
    if not rmemDefault: return None
    space = rmemDefault // 2
    if space > mss: space -= space % mss
    return min(space, 65535)


def _macSettings() -> dict[str, Any]:
    """macOS TCP settings from ``/usr/sbin/sysctl -n``, one name per call: a name this
    macOS lacks fails alone instead of taking the others with it."""
    found = {}
    for name in ("net.inet.tcp.rfc1323", "net.inet.tcp.sack", "net.inet.ip.ttl", "net.inet.tcp.ecn_initiate_out"):
        value = (_run(["/usr/sbin/sysctl", "-n", name]) or "").strip()
        if value.isdigit(): found[name] = int(value)
    return {"timestamps": None if "net.inet.tcp.rfc1323" not in found else found["net.inet.tcp.rfc1323"] != 0,
            "sack": None if "net.inet.tcp.sack" not in found else found["net.inet.tcp.sack"] != 0,
            "default_ttl": found.get("net.inet.ip.ttl", 64),
            "ecn": None if "net.inet.tcp.ecn_initiate_out" not in found else found["net.inet.tcp.ecn_initiate_out"] != 0,
            "source": ["sysctl"] if found else []}


def _hostFamily() -> str | None:
    if sys.platform == "win32": return "windows"
    if sys.platform == "darwin": return "macos"
    if sys.platform == "ios": return "ios"
    if sys.platform == "android" or (sys.platform.startswith("linux") and "ANDROID_ROOT" in os.environ):
        return "android"
    if sys.platform.startswith("linux"): return "linux"
    return None


def _linuxLayout(settings: Mapping[str, Any]) -> tuple[str, int | None]:
    """The options Linux writes on a SYN for these sysctls (tcp_options_write():
    MSS, then SACK-permitted + timestamps or NOP NOP + timestamps, else NOP NOP +
    SACK-permitted, then NOP + window scale) and the window scale it picks."""
    kinds = [2]
    ts, sack, ws = (settings.get(k) is not False for k in ("timestamps", "sack", "window_scaling"))
    if ts: kinds += [4, 8] if sack else [1, 1, 8]
    elif sack: kinds += [1, 1, 4]
    wscale = None
    if ws:
        kinds += [1, 3]
        space = max(settings.get("tcp_rmem_max") or 6291456, settings.get("rmem_max") or 212992)
        wscale = max(0, min(14, space.bit_length() - 1 - 15))
    return "-".join(map(str, kinds)), wscale


def host_stack() -> dict[str, Any]:
    """This host's OS family, the TCP settings that shape its SYN (read without
    administrator rights) and the SYN it is expected to send on Ethernet (MSS 1460).
    Expected, not observed: a VPN, a system-wide proxy or a NAT that rewrites the SYN
    changes what a server sees."""
    family = _hostFamily()
    out: dict[str, Any] = {"os": family, "platform": sys.platform, "settings": {}, "expected": None}
    if family is None: return out
    sig = TCP_SIGNATURES[family]
    if family == "windows": settings = _windowsSettings()
    elif family in ("linux", "android"): settings = _linuxSettings()
    elif family == "macos": settings = _macSettings()
    else: settings = {"source": []}
    out["settings"] = settings
    layout, wscale, window = sig["layouts"][0], sig["wscale"][0], sig["window"][0]
    timestamps, notes = sig["timestamps"], []
    if family == "windows":
        if settings.get("timestamps") is None:
            layout, timestamps = None, None
            notes.append(f"{settings.get('unknown') or 'the TCP timestamps setting is unknown'}: the TCP options "
                         "and the JA4T this host sends are unknown, not assumed to be the stock Windows ones")
        elif settings["timestamps"]:
            # Windows with timestamps on: mss,nop,ws,sok,ts (p0f.fp "Windows 7 or 8").
            layout, timestamps = "2-1-3-4-8", True
            notes.append("TCP timestamps are on; stock Windows sends none. The layout with timestamps comes from "
                         f"the signature 'Windows 7 or 8' of {SOURCES['p0f']}, not from a capture of this host. "
                         "Zardaxt sees it in 0.6% of Windows sessions, and also in 0.6% of Linux and 0.2% of iOS "
                         "ones")
        level = settings.get("autotuning")
        if level != "normal":
            # Only "normal" is backed by the sources (FoxIO and Zardaxt: window scale 8). The
            # scale of the other levels is not confirmed by a source at hand.
            wscale = None
            notes.append(f"receive window auto-tuning level is {level or 'unknown'}, not normal: "
                         "the window scale this host sends is unknown")
    elif family in ("linux", "android"):
        layout, wscale = _linuxLayout(settings)
        timestamps = settings.get("timestamps") is not False
        window = _linuxWindow(settings.get("tcp_rmem_default"))
    elif family == "macos" and settings.get("timestamps") is False:
        layout, timestamps = None, False  # no published capture of this layout
        notes.append("net.inet.tcp.rfc1323 is off: no timestamps, layout not in the table")
    ecn = settings.get("ecn")
    expected = {"initial_ttl": settings.get("default_ttl") or sig["initial_ttl"], "df": sig["df"],
                "ip_id": sig["ip_id"], "options": layout, "wscale": wscale, "window": window, "mss": 1460,
                "timestamps": timestamps, "sack_permitted": settings.get("sack") is not False,
                "ecn_setup": settings["ecn_setup"] if "ecn_setup" in settings else
                None if ecn is None else ("classic" if ecn else "none")}
    if family in ("macos", "ios") and ecn is None: expected["ecn_setup"] = None  # both happen
    expected["ja4t"] = (ja4t(window, [int(k) for k in layout.split("-")], 1460, wscale)
                        if layout and window is not None and (wscale is not None or "3" not in layout.split("-"))
                        else None)
    out["expected"] = expected
    out["note"] = ". ".join(notes) + "." if notes else None
    return out


# ---------------------------------------------------------------------------
# comparison
# ---------------------------------------------------------------------------

def _summary(syn: Mapping[str, Any]) -> dict[str, Any]:
    """The compared fields of a parsed SYN."""
    ipId = syn.get("ip_id")
    return {"initial_ttl": syn.get("initial_ttl"), "df": syn.get("df"),
            "ip_id": None if ipId is None else ("zero" if ipId == 0 else "nonzero"),
            "options": "-".join(map(str, syn.get("options") or [])) or None, "wscale": syn.get("wscale"),
            "window": syn.get("window"), "mss": syn.get("mss"), "timestamps": syn.get("timestamps"),
            "sack_permitted": syn.get("sack_permitted"), "ecn_setup": syn.get("ecn_setup"), "ja4t": syn.get("ja4t")}


_FIELD_LABELS = {"initial_ttl": "initial TTL", "options": "TCP options", "wscale": "window scale",
                 "timestamps": "timestamps", "sack_permitted": "SACK permitted", "ecn_setup": "ECN on SYN",
                 "ip_id": "IP ID", "df": "DF", "window": "window", "mss": "MSS"}


#: Families whose SYN window is a multiple of the MSS of the interface: Linux rounds it down
#: (tcp_select_initial_window), and so does Windows (FoxIO: 64860 = 47 x 1380 behind
#: WireGuard, 62727 = 7 x 8961 on AWS jumbo frames; 64800 = 45 x 1440 over IPv6). Apple
#: sends 65535 (Zardaxt: every macOS/iOS session with Apple's option layout but 3).
_MSS_MULTIPLE_WINDOW = ("windows", "linux", "android")


def _checks(actual: Mapping[str, Any] | None, family: str, ipVersion: int = 4) -> list[dict[str, Any]]:
    """Field verdicts of ``actual`` against the family's expected values. ``kind`` is
    ``os`` for fields a stack decides, ``path`` for MSS (the link: 1460 on Ethernet)."""
    sig = TCP_SIGNATURES[family]
    expected = {"initial_ttl": [sig["initial_ttl"]], "options": list(sig["layouts"]), "wscale": list(sig["wscale"]),
                "timestamps": [sig["timestamps"]], "sack_permitted": [sig["sack_permitted"]],
                "ecn_setup": list(sig["ecn_setup"]), "ip_id": [sig["ip_id"]], "df": [sig["df"]],
                "window": list(sig["window"]), "mss": [1460 if ipVersion == 4 else 1440]}
    out = []
    for field, values in expected.items():
        value = None if actual is None else actual.get(field)
        if field in ("ip_id", "df") and ipVersion == 6: continue
        if value is None: verdict = "unknown"
        elif field == "window" and family in _MSS_MULTIPLE_WINDOW and actual and actual.get("mss") \
                and value % actual["mss"] == 0: verdict = "match"  # a multiple of the MSS
        else: verdict = "match" if value in values else "differs"
        check = {"field": field, "kind": "path" if field == "mss" else "os", "expected": values,
                 "actual": value, "verdict": verdict}
        if field == "window" and family in _MSS_MULTIPLE_WINDOW: check["or"] = "a multiple of the MSS"
        out.append(check)
    return out


def _proxyLabel(url: str | None) -> str | None:
    """A proxy URL for the report: scheme (lower case), host and port, never the user name
    or password. ``url`` has been checked by tamamo's proxy parser; anything it still
    cannot split shows as a placeholder rather than as the raw string."""
    if not url: return None
    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
        port = parts.port
    except ValueError: return "(unparsable proxy URL)"
    host = parts.hostname or ""
    if ":" in host: host = f"[{host}]"
    return f"{(parts.scheme or 'http').lower()}://{host}{f':{port}' if port else ''}"


def _optionRoute(options: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """The TCP proxy of a session built from ``options``, without building it, checked and
    normalized as the session would (SessionConfigurationError on a bad URL): proxy=
    ("" = direct), else the environment's (the https one first; a variable without a scheme
    is an HTTP proxy) unless trust_env=False. no_proxy is not applied, as it depends on the
    target host, except "*" (no proxy for any host)."""
    from . import _environProxies, _noProxy, _proxyUrl
    proxy = _proxyUrl(options.get("proxy"))
    _proxyUrl(options.get("udp_proxy"), "udp_proxy")
    noProxy = options.get("no_proxy")
    if proxy == "" or (noProxy is not None and _noProxy(noProxy).everything): return None, None
    if proxy: return proxy, "proxy="
    if options.get("trust_env", True) is False: return None, None
    found, envNoProxy = _environProxies()
    if noProxy is None and envNoProxy.everything: return None, None
    for scheme in ("https", "all", "http"):
        if scheme in found and found[scheme][0]: return found[scheme][0], found[scheme][1]
    return None, None


_OS_NAMES = {"windows": "Windows", "macos": "macOS", "ios": "iOS", "linux": "Linux", "android": "Android"}


def _osName(family: str | None) -> str:
    return _OS_NAMES.get(family or "", family or "an unknown OS")


def _explain(report: Mapping[str, Any]) -> tuple[str, list[str]]:
    claimed, basis, verdict = _osName(report["claimed_os"]), report["basis"], report["verdict"]
    host, route, observed = report["host"], report["route"], report["observed"]
    advice: list[str] = []
    differing = [_FIELD_LABELS[c["field"]] for c in report["checks"] if c["verdict"] == "differs" and c["kind"] == "os"]
    if basis == "unknown" and route["proxy"]:
        text = (f"The target sees the SYN of the proxy {route['proxy']}, not this host's, and no echo server was "
                "asked. Nothing about it is known.")
        advice.append("Pass echo_url= (an echo server you run, for example scripts/syn_echo.py on a VPS) to see "
                      "the SYN the proxy sends.")
    elif basis == "unknown":
        text = (f"This host ({host.get('platform') or 'an unknown platform'}) has no entry in the table of TCP "
                "stacks, so the SYN it sends is not known, and no echo server was asked.")
        advice.append("Pass echo_url= (an echo server you run, for example scripts/syn_echo.py on a VPS) to see "
                      "the SYN this host sends.")
    elif basis == "observed":
        who = "the proxy" if route["proxy"] else "this host or a VPN/NAT on the path"
        if (observed or {}).get("source") == "zardaxt":
            who += (" (Zardaxt reports the SYN it saw from this IP address, which may be another connection "
                    "behind the same IP)")
        if verdict == "match":
            text = f"The SYN the echo server saw fits {claimed}, the OS the profile claims. It came from {who}."
        else:
            text = (f"The SYN the echo server saw does not fit {claimed}, the OS the profile claims: "
                    f"{', '.join(differing)} differ. It came from {who}.")
    elif verdict == "unknown":
        text = (f"Expected, not observed: what this {_osName(host['os'])} host sends is not known "
                f"({(host.get('note') or 'its TCP settings could not be read').rstrip('.')}), so whether it fits {claimed}, "
                "the OS the profile claims, is unknown.")
        advice.append("Pass echo_url= (an echo server you run, for example scripts/syn_echo.py on a VPS) to see "
                      "the SYN this host sends.")
    elif report.get("tcp_syn"):
        text = (f"Expected, not observed: with tcp_syn='{report['tcp_syn']}' this host sends the SYN of "
                f"{_osName(report['tcp_syn'])}, which {'fits' if verdict == 'match' else 'does not fit'} {claimed}, "
                f"the OS the profile claims{'' if verdict == 'match' else ': ' + ', '.join(differing) + ' differ'}. "
                "A VPN or a system-wide proxy changes what the target sees; check with echo_url=.")
    else:
        text = (f"Expected, not observed: this {_osName(host['os'])} host should send a SYN that "
                f"{'fits' if verdict == 'match' else 'does not fit'} {claimed}, the OS the profile claims"
                f"{'' if verdict == 'match' else ': ' + ', '.join(differing) + ' differ'}. A VPN or a "
                "system-wide proxy changes what the target sees; check with echo_url=.")
    if verdict == "differs" and basis != "unknown":
        stack = observed or {}
        if basis == "observed" and stack.get("options") and "-".join(map(str, stack["options"])) == "2-4-8-1-3" \
                and report["claimed_os"] not in ("linux", "android"):
            advice.append("The option order 2-4-8-1-3 is Linux's: the SYN comes from a Linux stack "
                          "(a proxy, a VPN exit or the host).")
        synOs = report.get("tcp_syn")
        if synOs and synOs != report["claimed_os"]:
            advice.append(f"tcp_syn='{synOs}' sends the SYN of {_osName(synOs)}, not of {claimed}; "
                          "tcp_syn='profile' sends the one of the profile's OS.")
        elif synOs:
            advice.append(f"tcp_syn sent the SYN of {claimed}, and the target saw another: something on the path "
                          "(a VPN, a NAT or a proxy that rewrites the SYN) changed it.")
        elif basis == "observed" or host.get("os") != report["claimed_os"]:
            advice.append(f"Run on a host with {claimed}, or route the traffic through a proxy or VPN exit that "
                          f"runs {claimed}. On Windows, tcp_syn='profile' sends the SYN of {claimed} through the "
                          "WinDivert driver (administrator rights; docs/tcp-syn.md).")
    settings = host.get("settings") or {}
    if host.get("os") == "windows" and report["claimed_os"] == "windows" and settings.get("timestamps") \
            and not route["proxy"] and not report.get("tcp_syn"):
        advice.append("Stock Windows sends no TCP timestamps and this host does. As administrator: "
                      "netsh int tcp set global timestamps=disabled")
    mss = (observed or {}).get("mss")
    if mss and mss < (1460 if (observed or {}).get("ip_version", 4) == 4 else 1440):
        advice.append(f"MSS {mss} is below the Ethernet value: the path has a tunnel (VPN, PPPoE, cellular). "
                      "JA4T users read a low MSS as a sign of a VPN.")
    if report.get("claimed_os_note"): advice.append(report["claimed_os_note"])
    return text, advice


def tcp_fingerprint(profile: Any = None, /, *, echo_url: str | None = None, **session_options: Any) -> dict[str, Any]:
    """Compare the TCP SYN a target sees with the OS a profile claims.

    ``profile``: a profile name, a session or ``None`` (the default profile);
    ``session_options``: session options (``client_os=``, ``proxy=``, ``udp_proxy=``,
    ``trust_env=``, ...). Without ``echo_url`` nothing is sent: the SYN is the one this
    host is expected to send (``basis`` ``"expected, not observed"``), or unknown when a
    proxy carries the connection. With ``echo_url``, one GET goes through a session with
    these options to that echo server (``scripts/syn_echo.py``, or a saved Zardaxt
    ``/classify?detail=1`` service) and the SYN it reports is compared (``basis``
    ``"observed"``).

    With ``tcp_syn=`` (or a session that has it) the expected SYN is the one it sends
    instead of this host's (:func:`syn_expected`).

    Returns ``profile``, ``claimed_os``, ``claimed_os_note``, ``tcp_syn`` (the OS whose SYN
    ``tcp_syn=`` sends, or ``None``), ``expected`` (the table entry
    of the claimed OS), ``host`` (:func:`host_stack`), ``route``, ``observed``, ``basis``,
    ``checks`` (per field: ``expected``, ``actual``, ``verdict`` ``match`` / ``differs`` /
    ``unknown``), ``verdict``, ``explanation`` and ``advice``."""
    from . import _SESSION_OPTIONS, _SYN_PROXY, AsyncSession, Session, SessionConfigurationError, _checkOptions, _tcpSyn
    owned = core = None
    if isinstance(profile, (Session, AsyncSession)):
        if session_options: raise SessionConfigurationError("pass session options or a session, not both")
        core = profile._core
        name, clientOs = core.client_identifier or None, core.client_os
    else:
        _checkOptions("tcp_fingerprint()", session_options, _SESSION_OPTIONS)
        if profile is not None and session_options.get("client_identifier") not in (None, profile):
            raise SessionConfigurationError("pass the profile once: positionally or as client_identifier=")
        name = profile if profile is not None else session_options.get("client_identifier")
        clientOs = session_options.get("client_os")
    try: claimed = profile_os_family(name, clientOs)
    except ValueError as exc: raise SessionConfigurationError(str(exc)) from None
    family = claimed["os"]
    if core is not None: synOs = core.tcp_syn
    else: synOs = _tcpSyn(session_options.get("tcp_syn"), client_os=family,
                          identifier=None if session_options.get("ja3_string") else name or "")

    observed = None
    if echo_url is not None:
        if core is None:
            options = dict(session_options)
            if name is not None: options["client_identifier"] = name
            owned = Session(**options)
            core = owned._core
        try:
            response = core._request("GET", echo_url)
            proxy, source = core._route(echo_url, None)
        finally:
            if owned is not None: owned.close()
        if response.status_code != 200:
            raise ValueError(f"the echo server answered {response.status_code}, not 200")
        try: document = response.json()
        except ValueError: raise ValueError("the echo server's reply is not JSON") from None
        observed = observed_syn(document)
    elif core is not None:
        proxy, source = core.proxy, "proxy=" if core.proxy else None
        if proxy is None and core._envProxies:
            entry = core._envProxies.get("https") or core._envProxies.get("all") or core._envProxies.get("http")
            if entry: proxy, source = entry
    else:
        proxy, source = _optionRoute(session_options)
    if synOs and proxy:  # as a session with tcp_syn= refuses that route
        raise SessionConfigurationError(_SYN_PROXY + ("" if source in (None, "proxy=") else
                                                      f" (the proxy comes from {source}; trust_env=False ignores it)"))
    if core is not None: udpProxy, httpVersion = core.udp_proxy, core.http_version
    else: udpProxy, httpVersion = session_options.get("udp_proxy"), session_options.get("http_version")

    notes = []
    if proxy: notes.append("Through a proxy the target sees the proxy's SYN, not this host's.")
    if str(httpVersion or "") == "3" or udpProxy:
        notes.append("HTTP/3 runs over UDP (QUIC): those connections send no TCP SYN to the target"
                     + (f"; QUIC goes through {_proxyLabel(udpProxy)}" if udpProxy else "")
                     + ". Fallbacks to HTTP/2 or HTTP/1.1 are TCP and carry the SYN checked here.")
    route = {"proxy": _proxyLabel(proxy), "source": source, "udp_proxy": _proxyLabel(udpProxy), "notes": notes}

    host = host_stack()
    if observed is not None:
        basis, actual, ipVersion = "observed", _summary(observed), observed.get("ip_version", 4)
    elif proxy or (host["expected"] is None and not synOs):
        basis, actual, ipVersion = "unknown", None, 4
    elif synOs:
        basis, actual, ipVersion = "expected, not observed", syn_expected(synOs, host), 4
    else:
        basis, actual, ipVersion = "expected, not observed", host["expected"], 4
    checks = _checks(actual, family, ipVersion)
    osChecks = [c["verdict"] for c in checks if c["kind"] == "os"]
    if "differs" in osChecks: verdict = "differs"
    elif all(v == "unknown" for v in osChecks) or any(
            c["verdict"] == "unknown" for c in checks if c["field"] in ("options", "timestamps")):
        verdict = "unknown"  # without the option layout the SYN cannot be said to fit
    else: verdict = "match"
    sig = TCP_SIGNATURES[family]
    report: dict[str, Any] = {
        "profile": name or None, "claimed_os": family, "claimed_os_note": claimed["note"], "tcp_syn": synOs,
        "expected": {"os": family, "ja4t": [dict(v, source=SOURCES[v["source"]]) for v in sig["variants"]],
                     **{k: sig[k] for k in ("initial_ttl", "df", "ip_id", "timestamps", "sack_permitted",
                                            "p0f_layout", "notes")},
                     "layouts": list(sig["layouts"]), "wscale": list(sig["wscale"]), "window": list(sig["window"]),
                     "ecn_setup": list(sig["ecn_setup"])},
        "host": host, "route": route, "observed": observed, "basis": basis, "checks": checks, "verdict": verdict}
    report["explanation"], report["advice"] = _explain(report)
    return report


# ---------------------------------------------------------------------------
# text report (the command line)
# ---------------------------------------------------------------------------

def _show(value: Any) -> str:
    if value is None: return "-"
    if isinstance(value, bool): return "yes" if value else "no"
    if isinstance(value, (list, tuple)): return " or ".join(_show(v) for v in value)
    return str(value)


def format_report(report: Mapping[str, Any], width: int = 100) -> str:
    """:func:`tcp_fingerprint`'s result as readable text."""
    import textwrap
    host, route, sig = report["host"], report["route"], report["expected"]
    lines = [f"TCP/IP fingerprint check for {report['profile'] or 'the default profile'}", ""]
    lines.append(f"Profile claims    {_osName(report['claimed_os'])}: JA4T {sig['ja4t'][0]['ja4t']}, TTL {sig['initial_ttl']}")
    if host["expected"]:
        settings = host.get("settings") or {}
        facts = ", ".join(f"{k} {_show(settings[k])}" for k in ("timestamps", "ecn", "autotuning", "default_ttl")
                          if settings.get(k) is not None)
        lines.append(f"This host         {_osName(host['os'])}: expected JA4T {host['expected']['ja4t'] or 'unknown'}, "
                     f"TTL {host['expected']['initial_ttl']}")
        if facts: lines.append(f"                  {facts} (from {', '.join(settings.get('source') or ['defaults'])})")
    else:
        lines.append(f"This host         {host['platform']}: no table entry")
    if host.get("note"): lines.extend(textwrap.wrap(host["note"], width, initial_indent=" " * 18,
                                                    subsequent_indent=" " * 18))
    if report.get("tcp_syn"):
        lines.append(f"tcp_syn           the SYN of {_osName(report['tcp_syn'])}, not this host's (WinDivert)")
    lines.append(f"Route             {'proxy ' + route['proxy'] if route['proxy'] else 'direct (no proxy configured)'}"
                 + (f" from {route['source']}" if route["source"] and route["source"] != "proxy=" else ""))
    observed = report["observed"]
    if observed:
        by = ("observed by Zardaxt for this IP, may include other connections behind the same IP"
              if observed.get("source") == "zardaxt" else f"by {observed.get('source')}")
        lines.append(f"Observed          JA4T {observed.get('ja4t')}, TTL {observed.get('ttl')} "
                     f"({by}{', client ' + str(observed['client']) if observed.get('client') else ''})")
    lines.append(f"Basis             {report['basis']}")
    lines.append("")
    seen = {"observed": "target saw", "unknown": "target sees"}.get(
        report["basis"], "tcp_syn sends (expected)" if report.get("tcp_syn") else "host sends (expected)")
    rows = [("Field", f"{_osName(report['claimed_os'])} sends", seen, "verdict")]
    rows += [(_FIELD_LABELS[c["field"]], _show(c["expected"]) + (f" or {c['or']}" if c.get("or") else ""), _show(c["actual"]),
              c["verdict"] + (" (path)" if c["kind"] == "path" else "")) for c in report["checks"]]
    widths = [max(len(r[i]) for r in rows) for i in range(4)]
    for row in rows: lines.append("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip())
    lines.append("")
    lines.append(f"Verdict: {report['verdict']}" + (f" ({report['basis']})" if report["basis"] != "unknown" else ""))
    lines.extend(textwrap.wrap(report["explanation"], width))
    for note in route["notes"]: lines.extend(textwrap.wrap(note, width))
    if report["advice"]:
        lines.append("")
        lines.append("What you can do:")
        for item in report["advice"]:
            lines.extend(textwrap.wrap(item, width, initial_indent="  - ", subsequent_indent="    "))
    return "\n".join(lines) + "\n"

