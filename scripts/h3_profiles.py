"""Build native/h3profiles.json — the HTTP/3 and QUIC fingerprints of real browsers —
from captures made with scripts/h3_browsers.py (scripts/h3_capture.py).

  python scripts/h3_profiles.py CAPTURE_DIR [--out native/h3profiles.json] [--merge]
  python scripts/h3_profiles.py --device LOG.jsonl [--device ...] --peer IP --merge
  python scripts/h3_profiles.py [CAPTURE_DIR] [--device ...] --merge --only NAME [--only ...]

--device reads the logs of scripts/device_capture.py (phones, the iOS Simulator):
every QUIC connection of the peer becomes one capture of the Apple client its
requests name (APPLE_CLIENTS). Each log is read once, however it is given (relative
or absolute, in another letter case), in the order of the file names regardless of
case (capture-<time>.jsonl: the oldest first), then of the full paths, whatever the
order on the command line.

--only rebuilds the named captures (or the captures of the named profiles) and their
profiles, and keeps the other captures and profiles as they are in --out. The lenders
(LENDERS) that a named capture takes from (SAME_STACK, COMPOSED) are not written out,
so they are built along from the inputs: without them a capture would lose, for
example, its transport parameter rotation. What the rebuild would also change in the
other captures and profiles, and which other captures take from a rebuilt one, is
reported, not written.

The new --out and tamamo/profiles.py (HTTP3_FINGERPRINTS) are made before either is
written, and are written through temporary files, both or neither. tamamo/profiles.py
is written only when --out is the default, native/h3profiles.json: a trial run to
another file leaves it alone.

Every entry records the build it was captured from. Only the stable parts of a
capture are kept; what varies per connection (extension and transport parameter
order, GREASE values, connection IDs, chaos layout) is described, not copied.
"""
from __future__ import annotations

import argparse
import difflib
import glob
import json
import os
import re
import stat
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from h3_capture import H3_SETTING_NAMES, TP_NAMES  # noqa: E402

SETTING_IDS = {v: k for k, v in H3_SETTING_NAMES.items()}
TP_IDS = {v: k for k, v in TP_NAMES.items()}
VARINT_TPS = {0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0E, 0x20, 0x3127, 0xFF04DE1B}

ROOT = Path(__file__).resolve().parents[1]
# the file that the native library embeds; only a run that writes it updates PROFILES_PY
DEFAULT_OUT = ROOT / "native" / "h3profiles.json"
PROFILES_PY = ROOT / "tamamo" / "profiles.py"
FINGERPRINTS_BEGIN, FINGERPRINTS_END = "# --- HTTP3_FINGERPRINTS begin ---\n", "# --- HTTP3_FINGERPRINTS end ---"

# tamamo profile -> capture, and how the capture relates to it
PROFILE_SOURCES: dict[str, tuple[str, str]] = {}
for v in (103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 116, 117, 120, 124, 130, 131, 133, 144, 146, 150, 152):
    PROFILE_SOURCES[f"chrome_{v}"] = (f"chrome_{v}", "captured")
for name in ("chrome_116_PSK", "chrome_130_PSK", "chrome_131_PSK", "chrome_133_PSK",
             "chrome_144_PSK", "chrome_146_PSK", "chrome_150_PSK", "chrome_152_PSK"):
    PROFILE_SOURCES[name] = (name.split("_PSK")[0], "captured (the PSK variant differs in TCP resumption only)")
# Chrome 133 with a field-trial seed sends ALPS under the new codepoint (17613) over TCP
# and QUIC; the capture (Chrome for Testing, no seed) has the old one (17513). The native
# side rewrites it; ja4 is the QUIC JA4 then (Chrome 133 on the Android 16 emulator).
PROFILE_OVERRIDES: dict[str, dict] = {
    name: {"alps_codepoint": 17613, "ja4": "q13d0311h3_55b375c5d22e_653d80c3fe9d"}
    for name in ("chrome_133", "chrome_133_PSK")}
PROFILE_SOURCES["chrome_113"] = ("chrome_112", "Chrome 112: Chrome 113 on the Android 14 emulator sent its QUIC ClientHello and HTTP/3 layer")
# Chrome 116 with the PostQuantumKyber field trial: X25519Kyber768 over QUIC as well
PROFILE_SOURCES["chrome_116_PSK_PQ"] = ("chrome_116_pq", "captured with --enable-features=PostQuantumKyber")
for name, base in (("edge_99", "chrome_99"), ("edge_101", "chrome_101"), ("edge_131", "chrome_131"),
                   ("edge_latest", "chrome_131"), ("brave_146", "chrome_146"), ("brave_146_PSK", "chrome_146")):
    PROFILE_SOURCES[name] = (base, "Chromium of the same major version (same network stack)")
for name, base in (("opera_89", "opera_89.0.4447.83"), ("opera_90", "opera_90.0.4480.84"), ("opera_91", "opera_91.0.4516.77")):
    PROFILE_SOURCES[name] = (base, "captured")
for v in (102, 104, 105, 106, 108, 110, 117, 120, 123, 132, 133, 135, 146, 147, 148):
    PROFILE_SOURCES[f"firefox_{v}"] = (f"firefox_{v}.0", "captured")
PROFILE_SOURCES["firefox_146_PSK"] = ("firefox_146.0", "captured (the PSK variant differs in TCP resumption only)")
PROFILE_SOURCES["firefox_147_PSK"] = ("firefox_147.0", "captured (the PSK variant differs in TCP resumption only)")
PROFILE_SOURCES["firefox_159"] = ("firefox_159.0", "captured")
PROFILE_SOURCES["firefox_161"] = ("firefox_161.0.1", "captured")
# versions added from captures (scripts/browser_hellos.py): every profile in
# chrome_hellos.json and firefox_hellos.json takes the HTTP/3 capture of its build
# (h3_browsers.py names it chrome_<milestone>, firefox_<version>, and edge_, brave_,
# opera_<version>, the key of the TCP capture)
_NATIVE = Path(__file__).resolve().parents[1] / "native"
for _browser in ("chrome", "firefox"):
    _hellos = json.loads((_NATIVE / f"{_browser}_hellos.json").read_text(encoding="utf-8"))
    for _name, _entry in _hellos["profiles"].items():
        # chrome_*_android: Chrome 69 to 91 on Android emulators, no HTTP/3 capture
        if _name in PROFILE_SOURCES or _name.endswith("_android"):
            continue
        if "_" in _entry["capture"]:  # Edge, Brave, Opera: <browser>_<version>, the name of both captures
            _source = _entry["capture"]
        else:
            _source = f"chrome_{_entry['capture'].split('.')[0]}" if _browser == "chrome" else f"firefox_{_entry['capture']}"
        PROFILE_SOURCES[_name] = (_source, "captured (the PSK variant differs in TCP resumption only)"
                                  if _entry.get("psk") else "captured")
# Apple: WebKit (Safari, and Chrome on iOS for page loads) and URLSession apps share
# the system's QUIC stack, but differ in transport parameters from iOS 27 on and in
# the HTTP/3 request headers. iPhone 13 Pro captures, 2026-12-09.
_WEBKIT = "Safari and Chrome iOS page loads (WebKit) on the iPhone"
PROFILE_SOURCES["safari_ios_26_0"] = ("safari_ios_26.6", "Safari 26.6 of iOS 26.6-26.7 (its TCP TLS and HTTP/2 SETTINGS match 26.0)")
PROFILE_SOURCES["safari_ios_26_7"] = ("safari_ios_26.6", "captured (" + _WEBKIT + ")")
PROFILE_SOURCES["chrome_ios_26_7"] = ("safari_ios_26.6", "captured (" + _WEBKIT + ")")
PROFILE_SOURCES["safari_ios_27_2"] = ("safari_ios_27.2", "captured (" + _WEBKIT + ")")
PROFILE_SOURCES["chrome_ios_27_2"] = ("safari_ios_27.2", "captured (" + _WEBKIT + ")")
PROFILE_SOURCES["cfnetwork_ios_26_7"] = ("cfnetwork_ios_26", "captured (URLSession, Shortcuts)")
# iOS 16: iPhone 8 captures of 16.7.8 and 16.7.16, 2026-12-09 (the same network side);
# iOS 16.0 is not captured, its TCP TLS and HTTP/2 SETTINGS match 16.6
PROFILE_SOURCES["safari_ios_16_7"] = ("safari_ios_16.6", "captured (Safari 16.6 and 16.6.2 on the iPhone)")
PROFILE_SOURCES["safari_ios_16_0"] = ("safari_ios_16.6", "Safari 16.6 of iOS 16.7 (its TCP TLS and HTTP/2 match 16.0)")
PROFILE_SOURCES["cfnetwork_ios_16_7"] = ("cfnetwork_ios_16", "captured (URLSession, Shortcuts)")
PROFILE_SOURCES["cfnetwork_ios_27_2"] = ("cfnetwork_ios_27", "captured (URLSession, Shortcuts)")

# Safari 18: the iOS Simulator on GitHub's macos-15-intel (scripts/apple_capture.sh),
# 2026-12-09; Safari 18.5 and 18.6 there send the same TCP TLS, HTTP/2 and headers as
# tamamo's safari_ios_18_5. Safari 18.5 kept TCP, 18.6 completed one HTTP/3 connection.
PROFILE_SOURCES["safari_ios_18_5"] = ("safari_ios_18.6", "Safari 18.6 in the iOS Simulator (its TCP TLS, HTTP/2 and "
                                                        "headers match 18.5 there)")
# Safari 17.0 and 18.0: the iOS 17.0 and 18.0 Simulators (downloaded on GitHub's
# macos-26-intel runner), 2026-12-10. Safari 18.0 kept TCP; its system's QUIC is that of
# URLSession there, which is Safari 17.0's (ClientHello and transport parameters)
PROFILE_SOURCES["safari_ios_17_0"] = ("safari_ios_17.0", "captured (Safari 17.0 in the iOS 17.0 Simulator)")
PROFILE_SOURCES["safari_ios_18_0"] = ("safari_ios_18.0", "the QUIC of iOS 18.0 (URLSession in the iOS 18.0 Simulator, "
                                                        "the same as Safari 17.0's) and the HTTP/3 layer of Safari "
                                                        "18.6; Safari 18.0 there kept TCP")

# Safari on macOS: the network stack of the macOS (GitHub's runners, apple_capture.sh,
# 2026-12-10), the same as the iOS of its generation; Safari 18 runs on macOS 15,
# Safari 26.0 on macOS 26. macOS 27 is not on the runners: Safari 27.2 there is not
# captured (on iOS 27 Safari adds max_idle_timeout to its transport parameters).
_MAC15 = "the network stack of macOS 15, which Safari 18 runs on"
PROFILE_SOURCES["safari_macos_18_0"] = ("safari_macos_15", f"Safari 26.6 on macOS 15.7.9 ({_MAC15})")
PROFILE_SOURCES["safari_macos_26_0"] = ("safari_macos_26", "Safari 26.6 and 27.2 on macOS 26.6.1 and 26.7.2 "
                                                          "(the network stack of macOS 26)")
PROFILE_SOURCES["safari_macos_26_6"] = ("safari_macos_26", "captured (Safari 26.6 on macOS 26.6.1)")
PROFILE_SOURCES["safari_macos_27_2"] = ("safari_macos_26", "captured (Safari 27.2 on macOS 26.7.2)")
PROFILE_SOURCES["safari_macos_26_6_on_15"] = ("safari_macos_15", "captured (Safari 26.6 on macOS 15.7.9)")

# macOS clients, which a user agent does not tell apart (Safari's freezes the macOS
# version): the client the capture script's last marker request named
# (/api/marker?client=...), and what it was
MARKER_CLIENTS: dict[str, tuple[str, dict]] = {
    "safari_macos_15": (r"^macos-safari-15\.", {"source": "macos", "device": "GitHub macos-15-intel runner",
                                                "os": "macOS 15.7.9", "version": "26.6", "clients": "Safari 26.6"}),
    "safari_macos_26": (r"^macos-safari-26\.", {"source": "macos", "device": "GitHub macos-26 runners",
                                                "os": "macOS 26.6.1 (x86_64), 26.7.2 (arm64)", "version": "26.6",
                                                "clients": "Safari 26.6, 27.2"}),
}

# device capture name -> the user agents of its requests, and what it was; the first
# match wins, a name starting with _ is not a client to build
APPLE_CLIENTS: dict[str, tuple[str, dict]] = {
    "safari_ios_18.6": (r"iPhone OS 18_[56] like Mac OS X\).*Version/18\.[56] ",
                        {"source": "simulator", "device": "iPhone XS Max (Simulator)",
                         "os": "iOS 18.5, 18.6 Simulator (Xcode 16.4, macOS 15.7.9)", "version": "18.6",
                         "clients": "Safari 18.5, 18.6"}),
    # URLSession from a command-line tool in the Simulator: the QUIC stack of the apps, but
    # no app (it offers TLS 1.0 and 1.1), so it only lends its parameter rotation (LENDERS)
    "cfnetwork_sim_18": (r"^urlsession-sim .*CFNetwork/3826\.",
                         {"source": "simulator", "device": "iPhone XS Max (Simulator)",
                          "os": "iOS 18.5, 18.6 Simulator (Xcode 16.4, macOS 15.7.9)", "version": "3826.600.41",
                          "clients": "URLSession (command-line tool)"}),
    "safari_ios_17.0": (r"iPhone OS 17_0 like Mac OS X\).*Version/17\.0 ",
                        {"source": "simulator", "device": "iPhone XS Max (Simulator)",
                         "os": "iOS 17.0 Simulator (Xcode 26.6, macOS 26.7.3)", "version": "17.0",
                         "clients": "Safari 17.0"}),
    # URLSession in the iOS 17.0 and 18.0 Simulators: one QUIC stack (the same ClientHello
    # and transport parameters as Safari 17.0); lends its rotation and, to Safari 18.0
    # (COMPOSED), its QUIC layer
    "cfnetwork_sim_17_18": (r"^urlsession-sim .*CFNetwork/(1474|1568)\b",
                            {"source": "simulator", "device": "iPhone XS Max (Simulator)",
                             "os": "iOS 17.0, 18.0 Simulator (Xcode 26.6, macOS 26.7.3)", "version": "1568.100.1",
                             "clients": "URLSession (command-line tool)"}),
    # the other Simulator and macOS clients, and the capture script's own markers
    "_other": (r"^urlsession-|^curl/|\(Macintosh;", {}),
    "safari_ios_26.6": (r"Version/26\.6[ .]|iPhone OS 26_[67]_\d like Mac OS X\).*CriOS/",
                        {"source": "device", "device": "iPhone 13 Pro", "os": "iOS 26.6.1, 26.7.3",
                         "version": "26.6", "clients": "Safari 26.6.1, 26.6.3; Chrome iOS 159"}),
    "safari_ios_27.2": (r"Version/27\.2[ .]|iPhone OS 27_2_\d like Mac OS X\).*CriOS/",
                        {"source": "device", "device": "iPhone 13 Pro", "os": "iOS 27.2.1",
                         "version": "27.2", "clients": "Safari 27.2; Chrome iOS 159"}),
    "safari_ios_16.6": (r"Version/16\.6[ .]", {"source": "device", "device": "iPhone 8", "os": "iOS 16.7.8, 16.7.16",
                                              "version": "16.6", "clients": "Safari 16.6, 16.6.2"}),
    "cfnetwork_ios_16": (r"CFNetwork/1410\.", {"source": "device", "device": "iPhone 8", "os": "iOS 16.7.8, 16.7.16",
                                               "version": "1410.1", "clients": "Shortcuts (URLSession)"}),
    "cfnetwork_ios_26": (r"CFNetwork/3860\.", {"source": "device", "device": "iPhone 13 Pro", "os": "iOS 26.6.1, 26.7.3",
                                               "version": "3860.700", "clients": "Shortcuts (URLSession)"}),
    "cfnetwork_ios_27": (r"CFNetwork/3896\.", {"source": "device", "device": "iPhone 13 Pro", "os": "iOS 27.2.1",
                                               "version": "3896.200.61", "clients": "Shortcuts (URLSession)"}),
}
ALL_CLIENTS: dict[str, tuple[str, dict]] = {**MARKER_CLIENTS, **APPLE_CLIENTS}
# Safari's own user agent on a Mac (MARKER_CLIENTS count only these connections)
MAC_SAFARI_UA = r"\(Macintosh; .*\) AppleWebKit/[\d.]+ \(KHTML, like Gecko\) Version/[\d.]+ Safari/[\d.]+$"


# Network.framework from iOS 18 to 26.2 (and macOS 15) ends the transport parameters
# with 0xff080808 (one byte: 06 on iOS 18, 07 on iOS 26.0 to 26.2, 04 on macOS 15),
# outside their rotation; iOS 16 and iOS 26.4 on, Simulator or phone, leave it out.
# It is kept: the Simulator of 26.4 and 26.5 sends what a phone on 26.6 does.


# Apple's stack before iOS 18 takes the header order from a hash table: it depends on
# the set of headers (adding Referer reorders the rest), so the captured orders are
# kept, and a request picks the one that has its headers
HASHED_HEADER_ORDER: frozenset[str] = frozenset({"safari_ios_16.6", "cfnetwork_ios_16", "safari_ios_17.0"})

# a client on the same QUIC stack (Network.framework of the same iOS) as another,
# captured less: one connection takes the other's transport parameter rotation when
# its order is a rotation of the same cycle, and a ClientHello sent to an IP address
# (no server_name) takes the other's when it is the same apart from that
SAME_STACK: dict[str, str] = {"cfnetwork_ios_16": "safari_ios_16.6", "safari_ios_18.6": "cfnetwork_sim_18",
                              "safari_ios_17.0": "cfnetwork_sim_17_18"}
# what a SAME_STACK capture takes from the other, when its own entry lacks it: the
# part's name (in the note and the messages) -> whether a QUIC entry lacks it
ROTATION = "transport parameter rotation"
SERVER_NAME_HELLO = "ClientHello with server_name (captured to an IP address)"
SAME_STACK_PARTS: dict[str, Callable[[dict], bool]] = {
    ROTATION: lambda quic: not quic.get("rotate_transport_parameters"),
    SERVER_NAME_HELLO: lambda quic: quic["ja4"][3] == "i",  # q13i...: no server_name
}
# captures that only lend (SAME_STACK, COMPOSED), not written out
LENDERS: frozenset[str] = frozenset({"cfnetwork_sim_18", "cfnetwork_sim_17_18"})
# a client whose own HTTP/3 was not captured: the QUIC layer (ClientHello, transport
# parameters, packets) of its system's stack, and the HTTP/3 layer (SETTINGS, priority,
# header order) of the nearest release of the same browser; capture name -> (QUIC from,
# HTTP/3 from, source). Safari 18.0's HTTP/3 SETTINGS are those of Safari 17.0 and 18.6
# alike; its HTTP/2 header order is Safari 18.6's.
COMPOSED: dict[str, tuple[str, str, dict]] = {
    "safari_ios_18.0": ("cfnetwork_sim_17_18", "safari_ios_18.6",
                        {"source": "simulator", "device": "iPhone XS Max (Simulator)",
                         "os": "Xcode 26.6 on macOS 26.7.3, Xcode 16.4 on macOS 15.7.9", "version": "18.0",
                         "clients": "URLSession in the iOS 18.0 Simulator (QUIC); Safari 18.6 in the iOS 18.6 Simulator (HTTP/3)"}),
}


def capture_of(name: str) -> str:
    """The capture of a profile (PROFILE_SOURCES), or the name itself."""
    return PROFILE_SOURCES[name][0] if name in PROFILE_SOURCES else name


def takes_from(name: str) -> list[str]:
    """The captures a capture takes from (SAME_STACK, COMPOSED)."""
    return ([SAME_STACK[name]] if name in SAME_STACK else []) + (list(COMPOSED[name][:2]) if name in COMPOSED else [])


def with_lenders(names: set[str]) -> set[str]:
    """The captures and the lenders (LENDERS) they take from (SAME_STACK, COMPOSED),
    and the lenders those take from: a lender is not written out, so a capture rebuilt
    alone needs it from the inputs. A written-out capture is taken from --out as it is,
    with what it took itself, so the closure stops there."""
    out, todo = set(names), sorted(names)
    while todo:
        for src in takes_from(todo.pop()):
            if src in LENDERS and src not in out:
                out.add(src)
                todo.append(src)
    return out


def taking_order() -> list[str]:
    """The captures that take from others (SAME_STACK, COMPOSED), each after the ones it
    takes from, so that a chain is made from finished entries: Safari 18.0 (COMPOSED)
    takes the HTTP/3 layer of Safari 18.6, which takes its rotation from
    cfnetwork_sim_18 (SAME_STACK). A circle is an error in the tables."""
    order: list[str] = []
    done: set[str] = set()

    def visit(name: str, path: list[str]) -> None:
        if name in done:
            return
        if name in path:
            raise ValueError(f"SAME_STACK and COMPOSED take in a circle: {' -> '.join([*path, name])}")
        for src in takes_from(name):
            visit(src, [*path, name])
        done.add(name)
        if name in SAME_STACK or name in COMPOSED:
            order.append(name)

    for name in sorted(set(SAME_STACK) | set(COMPOSED)):
        visit(name, [])
    return order


def same_stack_parts(entry: dict) -> list[str]:
    """What a SAME_STACK capture can take from the other (SAME_STACK_PARTS): the parts
    its own entry lacks."""
    return [part for part, lacks in SAME_STACK_PARTS.items() if lacks(entry["quic"])]


def take_same_stack(captures: dict, name: str) -> None:
    """Give a SAME_STACK capture the parts it lacks from the other capture of its stack."""
    like = SAME_STACK[name]
    c, sib = captures.get(name), captures.get(like)
    if not c or not sib:
        return
    notes = []
    ids = [t.get("id", "grease") for t in c["quic"]["transport_parameters"]]
    cycle = [t.get("id", "grease") for t in sib["quic"]["transport_parameters"]]
    tail = sum(1 for t in sib["quic"]["transport_parameters"] if t.get("pinned"))
    cut = len(cycle) - tail
    if sib["quic"].get("rotate_transport_parameters") and SAME_STACK_PARTS[ROTATION](c["quic"]) \
            and ids[cut:] == cycle[cut:] and _is_rotation(ids[:cut], cycle[:cut]):
        c["quic"]["rotate_transport_parameters"] = True
        c["quic"]["shuffle_transport_parameters"] = False
        _pin_tail(c["quic"]["transport_parameters"], tail)
        notes.append(ROTATION)
    ja4, sib_ja4 = c["quic"]["ja4"], sib["quic"]["ja4"]
    if SAME_STACK_PARTS[SERVER_NAME_HELLO](c["quic"]) and sib_ja4[3] == "d" \
            and ja4.split("_")[1:] == sib_ja4.split("_")[1:] and int(sib_ja4[6:8]) == int(ja4[6:8]) + 1:
        c["quic"]["client_hello"], c["quic"]["ja4"] = sib["quic"]["client_hello"], sib_ja4
        notes.append(SERVER_NAME_HELLO)
    if notes:
        c["note"] = f"{' and '.join(notes)} from {like} (same iOS)"


def compose(captures: dict, name: str) -> bool:
    """Make a COMPOSED capture of its sources; False if a part is missing. A source that
    is not built here (a lender is never in --out) is the part of the composed capture
    that --out already has."""
    quic_from, h3_from, source = COMPOSED[name]
    old = captures.get(name, {})
    q = captures[quic_from]["quic"] if quic_from in captures else old.get("quic")
    h = captures[h3_from]["h3"] if h3_from in captures else old.get("h3")
    if not (q and h):
        return False
    captures[name] = {"source": source | {"client_version": source["version"]},
                      "quic": json.loads(json.dumps(q)), "h3": json.loads(json.dumps(h)),
                      "note": f"QUIC of {quic_from}, HTTP/3 of {h3_from}"}
    return True


def dependants(name: str) -> list[str]:
    """The captures that take from a capture (SAME_STACK, COMPOSED)."""
    return sorted(n for n in set(SAME_STACK) | set(COMPOSED) if name in takes_from(n))


def check_only(ap: argparse.ArgumentParser, names: list[str], previous: dict, files: list[str], out: str) -> None:
    """Stop on an --only name that is neither a capture nor a profile, on a lender, and
    on a written-out capture that a named one takes from when --out lacks it."""
    captures = ({c for c, _ in PROFILE_SOURCES.values()} | {n for n in ALL_CLIENTS if not n.startswith("_")}
                | set(COMPOSED) | set(previous) | {re.sub(r"_\d$", "", Path(f).stem) for f in files})
    known = captures | set(PROFILE_SOURCES)
    for name in names:
        if name not in known:
            lower = {k.lower(): k for k in sorted(known)}
            close = [lower[m] for m in difflib.get_close_matches(name.lower(), lower, n=3)]
            ap.error(f"--only {name}: no capture or profile of that name"
                     + (f" (did you mean {', '.join(close)}?)" if close else ""))
        if capture_of(name) in LENDERS:
            lender, users = capture_of(name), dependants(capture_of(name))
            ap.error(f"--only {name}: {lender} is not written out, it lends to {', '.join(users)} (LENDERS): "
                     f"use {' or '.join('--only ' + u for u in users)}")
    requested = {capture_of(n) for n in names}
    for name in sorted(with_lenders(requested)):
        for src in takes_from(name):
            # a lender comes from the inputs; a written-out capture comes from --out
            # unless it is named too
            if src not in LENDERS and src not in requested and src not in previous:
                sys.exit(f"{name} takes from {src}, which is not in {out}: add --only {src}")


def profile_map(captures: dict, known: set[str]) -> tuple[dict, list[str]]:
    """The profiles (PROFILE_SOURCES that tamamo has) with a capture, and those without one."""
    profiles, missing = {}, []
    for profile, (cap, relation) in sorted(PROFILE_SOURCES.items()):
        if profile not in known:
            continue
        if cap in captures:
            profiles[profile] = {"capture": cap, "relation": relation, **PROFILE_OVERRIDES.get(profile, {})}
        else:
            missing.append(profile)
    return profiles, missing


def _num(name: str) -> int:
    if name in SETTING_IDS:
        return SETTING_IDS[name]
    return int(name, 16)


def _tp(t: dict, later: set[str]) -> dict:
    name = t["name"]
    if name == "grease":
        return {"kind": "grease"}
    tid = t["id"]
    if name == "initial_source_connection_id":
        return {"id": tid, "kind": "scid"}
    if name in ("version_information", "version_information_draft"):
        v = t.get("value")
        if isinstance(v, list):
            data = "".join(x[2:] for x in v)
        else:
            data = v
        words = [data[i:i + 8] for i in range(0, len(data), 8)]
        words = [w if (int(w, 16) & 0x0F0F0F0F) != 0x0A0A0A0A else "0a0a0a0a" for w in words]
        # the available versions come in a random order: keep the chosen one first
        return {"id": tid, "kind": "version_information", "hex": words[0] + "".join(sorted(words[1:]))}
    if tid in VARINT_TPS:
        return {"id": tid, "kind": "varint", "value": t.get("value", 0)}
    return {"id": tid, "kind": "bytes", "hex": t.get("value", "")}


def _shuffled(values: list) -> bool:
    return len({json.dumps(v) for v in values}) > 1


def _fixed_tail(name: str, orders: list[list]) -> int:
    """How many extensions end every hello in the same order while the rest are shuffled:
    NSS (Firefox) shuffles all but quic_transport_parameters and encrypted_client_hello;
    BoringSSL shuffles all. pre_shared_key and early_data, which only a resumed hello has,
    are left out."""
    if name.startswith(("chrome", "chromium", "opera", "edge", "brave")) or not _shuffled(orders):
        return 0
    orders = [[e for e in o if str(e) not in ("41", "42")] for o in orders]
    n = 0
    while all(len(o) > n for o in orders) and len({json.dumps(o[-1 - n]) for o in orders}) == 1:
        n += 1
    return n


def _is_rotation(order: list, cycle: list) -> bool:
    return len(order) == len(cycle) and any(order == cycle[i:] + cycle[:i] for i in range(len(cycle)))


def _rotation_tail(orders: list[list]) -> int | None:
    """How many parameters end every order outside the rotation of the rest, when every
    order is the same cycle entered at a different point (Network.framework); None if not."""
    if not _shuffled(orders):
        return None
    base = orders[0]
    for tail in range(len(base) - 1):
        cut = len(base) - tail
        if all(o[cut:] == base[cut:] and _is_rotation(o[:cut], base[:cut]) for o in orders):
            return tail
    return None


def _pin_tail(params: list[dict], tail: int) -> None:
    for t in params[len(params) - tail:] if tail else []:
        t["pinned"] = True


def _varint_len(v: int) -> int:
    return 1 if v < 64 else 2 if v < 16384 else 4 if v < 1 << 30 else 8


def _pn_len(packet: dict, quic: dict) -> int | None:
    """The packet number length of an Initial packet: recorded, or what its size
    leaves once the header, frames and AEAD tag are counted."""
    if "pn_len" in packet:
        return packet["pn_len"]
    size = 0
    for f in packet.get("frames", []):
        m = re.fullmatch(r"CRYPTO\((\d+),(\d+)\)", f)
        if m:
            off, n = int(m[1]), int(m[2])
            size += 1 + _varint_len(off) + _varint_len(n) + n
        elif f.startswith("PADDING("):
            size += int(f[8:-1])
        elif f == "PING":
            size += 1
        else:
            return None
    header = 1 + 4 + 1 + quic["dcid_len"] + 1 + quic["scid_len"] + _varint_len(quic.get("token_len", 0)) + quic.get("token_len", 0)
    rest = packet["len"] - header - size - 16
    for length_len in (2, 4, 1):
        if 1 <= rest - length_len <= 4:
            return rest - length_len
    return None


def build(caps: list[dict], name: str, device: bool = False) -> dict:
    firsts = [c["connections"][0] for c in caps if c.get("connections")]
    later = [c for cap in caps for c in cap["connections"][1:]]
    first = firsts[0]
    tls = first["tls"]
    tps = first["transport_parameters"]
    later_names = {t["name"] for c in later for t in c["transport_parameters"]}
    params = [_tp(t, later_names) for t in tps]
    grease_lens = [t["len"] for c in firsts + later for t in c["transport_parameters"] if t["name"] == "grease"]
    for p in params:
        if p["kind"] == "grease":
            p["max_len"] = 15 if max(grease_lens, default=0) > 0 else 0
    if "google_initial_rtt" in later_names and not any(t["name"] == "google_initial_rtt" for t in tps):
        # later connections to the same server announce the RTT measured before (us)
        params.append({"id": 0x3127, "kind": "initial_rtt"})
    # the connection that carried the navigation: its HTTP/3 control stream and requests
    nav = next((c for c in [first] + later if c["h3"]["requests"]), first)
    control = next((u for u in nav["h3"]["uni_streams"] if u["type"] == "control"), {"frames": []})
    frames = control.get("frames", [])
    settings = next((f["settings"] for f in frames if f["type"] == "SETTINGS"), [])
    order = [f["type"] for f in frames]
    greases = [f.get("len", 0) for cap in caps for c in cap["connections"] for u in c["h3"]["uni_streams"]
               if u["type"] == "control" for f in u.get("frames", []) if f["type"] == "GREASE"]
    updates = [f for f in frames if f["type"] == "PRIORITY_UPDATE"]
    req = nav["h3"]["requests"][0]
    headers = req.get("headers", [])
    priority = next((v for k, v in headers if k == "priority"), None)
    uni_ids = {u["type"]: u["stream"] for c in [first] + later for u in c["h3"]["uni_streams"]}
    qpack_data = {u["type"]: u.get("data") for c in [first] + later for u in c["h3"]["uni_streams"]}
    qpack = None
    if device and "qpack_encoder" not in uni_ids:
        qpack = None  # a decoder stream opened with its first instruction, never an encoder stream
    elif "qpack_encoder" in uni_ids or "qpack_decoder" in uni_ids:
        dec, enc = uni_ids.get("qpack_decoder", 1 << 30), uni_ids.get("qpack_encoder", 1 << 30)
        qpack = {
            "open": True,
            "decoder_first": dec < enc,
            # a stream type sent with no instruction behind it: the streams start eagerly
            "eager": qpack_data.get("qpack_encoder") == "" or qpack_data.get("qpack_decoder") == "",
            "zero_capacity": qpack_data.get("qpack_encoder") == "20",
        }
    packets = first["quic"]["initial_packets"]
    dcid_lens = {c["quic"]["dcid_len"] for c in firsts + later}
    pns = {c["quic"]["initial_packets"][0].get("pn", 0) for c in firsts + later if c["quic"]["initial_packets"]}
    chaos_seen = any(sum(1 for f in p.get("frames", []) if f.startswith("CRYPTO")) > 1 or "PING" in p.get("frames", [])
                     for c in firsts for p in c["quic"]["initial_packets"][:2])
    multi = len(first["quic"]["initial_datagrams"]) > 1
    chaos = "off"
    p0 = [f for f in packets[0]["frames"] if f.startswith("CRYPTO")] if packets else []
    if len(p0) == 2 and "PING" not in packets[0]["frames"] and p0[1].startswith("CRYPTO(0,") \
            and not p0[0].startswith("CRYPTO(0,"):
        chaos_seen = False
        chaos = "sni_slice"  # neqo: the part after the middle of the SNI first, no PING/PADDING frames
    if chaos_seen:
        if multi:
            p0 = [f for f in packets[0]["frames"] if f.startswith("CRYPTO")]
            chaos = "last_packet" if len(p0) == 1 and "PING" not in packets[0]["frames"] else "multi_packet"
        else:
            chaos = "single_packet"
    ext_orders = [c["tls"]["extensions"] for c in firsts + later if c["tls"]]
    # GREASE ECH: the payload length varies per connection (extension length - 58)
    ech = sorted({int(c["tls"]["extension_data"]["65037"][1:].split()[0]) - 58
                  for c in firsts + later if c["tls"] and "65037" in c["tls"].get("extension_data", {})})
    if ech and name.startswith(("chrome", "opera")) and set(ech) <= {128, 160, 192, 224}:
        ech = [128, 160, 192, 224]  # BoringSSL's GREASE ECH payload lengths
    tp_orders = [[t["name"] for t in c["transport_parameters"]] for c in firsts]
    entry = {
        "source": caps[0]["build"] | {"client_version": caps[0]["client"].get("version")},
        "quic": {
            "client_hello": tls["raw_hello"],
            "ech_grease_payload_lens": ech,
            "ja4": tls["ja4"],
            "shuffle_extensions": _shuffled(ext_orders),
            "shuffle_fixed_tail": _fixed_tail(name, ext_orders),
            "transport_parameters": params,
            "shuffle_transport_parameters": _shuffled(tp_orders),
            "initial_packet_size": first["quic"]["initial_datagrams"][0],
            # a length that varies between connections is random (quic-go: 8 to 20 bytes)
            "dcid_len": dcid_lens.pop() if len(dcid_lens) == 1 else 0,
            "scid_len": first["quic"]["scid_len"],
            # a first packet number that varies is random (neqo's distribution)
            "first_packet_number": pns.pop() if len(pns) == 1 else -1,
            "chaos": chaos,
            # PADDING frames fill the Initial packet, or zero bytes follow it (neqo)
            "pad_with_zeros": bool(packets) and packets[0]["len"] < first["quic"]["initial_datagrams"][0],
        },
        "h3": {
            "settings": [["GREASE"] if s[0] == "GREASE" else [_num(s[0]), s[1]] for s in settings],
            "grease_frame": "GREASE" in order,
            "grease_frame_max_len": max(greases, default=0),
            "priority_updates": bool(updates),
            "priority": priority or (updates[0]["value"] if updates else None),
            "priority_header": priority is not None,
            "pseudo_header_order": [k for k, _ in headers if k.startswith(":")],
            "qpack": qpack,
        },
    }
    tail = _rotation_tail(tp_orders)
    if tail is not None:
        entry["quic"]["shuffle_transport_parameters"] = False
        entry["quic"]["rotate_transport_parameters"] = True
        _pin_tail(params, tail)
    if chaos == "off" and len(packets) > 1:
        # the ClientHello split at a fixed size, the packets padded (Network.framework)
        c0 = [f for f in packets[0]["frames"] if f.startswith("CRYPTO")]
        c1 = [f for f in packets[1]["frames"] if f.startswith("CRYPTO")]
        pad = [f for f in packets[0]["frames"] if f.startswith("PADDING")]
        if len(c0) == 1 and c0[0].startswith("CRYPTO(0,") and pad and int(pad[0][8:-1]) > 32 and c1:
            n0 = int(c0[0][9:-1])
            if c1[0].startswith(f"CRYPTO({n0},"):
                entry["quic"]["max_initial_crypto_data"] = n0
    if chaos == "off":
        # PADDING frames after the CRYPTO frames (Network.framework); quic-go puts them first
        firsts_frames = [p["frames"] for c in firsts for p in c["quic"]["initial_packets"][:2] if "ACK" not in p.get("frames", [])]
        if firsts_frames and all(len(f) > 1 and f[-1].startswith("PADDING") and f[0].startswith("CRYPTO") for f in firsts_frames):
            entry["quic"]["initial_padding_last"] = True
    lens = {_pn_len(p, c["quic"]) for c in firsts for p in c["quic"]["initial_packets"][:2] if "ACK" not in p.get("frames", [])}
    if lens == {1}:
        entry["quic"]["initial_packet_number_len"] = 1
    if device and priority is not None:
        names = [k for k, _ in headers if not k.startswith(":")]
        i = names.index("priority")
        if i > 0:
            entry["h3"]["priority_after"] = names[i - 1]
    # the value is in captures recorded since the MAX_PUSH_ID frame is parsed
    push = next((f["value"] for c in firsts + later for u in c["h3"]["uni_streams"] if u["type"] == "control"
                 for f in u.get("frames", []) if f["type"] == "MAX_PUSH_ID" and f.get("value") is not None), None)
    if push is not None:
        entry["h3"]["max_push_id"] = push
    if name in HASHED_HEADER_ORDER:
        orders: list[list[str]] = []
        # every request recorded (a reload, with Cache-Control, has an order of its own),
        # Cookie included: the hash table places it as well (Safari 17.0: before
        # Sec-Fetch-Dest); a request without one takes the order without it
        recorded = caps[0].get("h3_requests") or [r.get("headers", []) for cap in caps for c in cap["connections"]
                                                   for r in c["h3"]["requests"]]
        for headers in recorded:
            o = [k.lower() for k, _ in headers if not k.startswith(":")]
            if o not in orders:
                orders.append(o)
        entry["h3"]["header_orders"] = sorted(orders, key=len)
    if len(caps) < 2:
        entry["note"] = f"one capture: order randomisation of {name} not verified"
    return entry


def device_caps(files: list[str], peer: str | None) -> dict[str, list[dict]]:
    """The QUIC connections in device_capture.py logs, one capture each, grouped by
    the Apple client their requests name; a connection with a navigation first."""
    groups: dict[str, list[dict]] = {}
    # every HTTP/3 request of a client: a "quic" record holds only the first ones
    # of its connection
    requests: dict[str, list[list]] = {}

    def client(marker: str, ua: str) -> str | None:
        name = next((n for n, (pattern, _) in MARKER_CLIENTS.items()
                     if re.search(pattern, marker) and re.search(MAC_SAFARI_UA, ua)), None)
        name = name or next((n for n, (pattern, _) in APPLE_CLIENTS.items() if re.search(pattern, ua)), None)
        return None if name is None or name.startswith("_") else name

    for f in files:
        marker = ""
        for line in Path(f).read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            if r.get("kind") == "request" and "/api/marker?client=" in r.get("path", ""):
                marker = r["path"].split("client=", 1)[1]
            if peer and r.get("peer") and not str(r["peer"]).startswith(peer + ":"):
                continue
            if r.get("kind") == "request" and r.get("proto") == "h3":
                name = client(marker, next((v for k, v in r["headers"] if k.lower() == "user-agent"), ""))
                if name is not None:
                    requests.setdefault(name, []).append(r["headers"])
                continue
            if r.get("kind") != "quic" or not r["h3"]["requests"] or not r.get("tls"):
                continue
            ua = next((v for q in r["h3"]["requests"] for k, v in q.get("headers", []) if k == "user-agent"), "")
            name = client(marker, ua)
            if name is None:
                continue
            conn = {k: r[k] for k in ("tls", "transport_parameters", "quic", "h3")}
            path = dict(conn["h3"]["requests"][0].get("headers", [])).get(":path", "")
            nav = path in ("/", "/urlsession") or path.startswith(("/auto", "/urlsession?"))
            cap = {"ok": True, "build": ALL_CLIENTS[name][1], "client": {"version": ALL_CLIENTS[name][1]["version"]},
                   "connections": [conn], "_nav": nav}
            groups.setdefault(name, []).append(cap)
    for name, caps in groups.items():
        caps.sort(key=lambda c: not c.pop("_nav"))
        caps[0]["h3_requests"] = requests.get(name, [])
    return groups


def known_profiles() -> set[str]:
    """tamamo's client identifiers (tls-client's profile map + native extra profiles
    + Firefox and Chrome profiles built from captures)."""
    native = Path(__file__).resolve().parents[1] / "native"
    names: set[str] = set()
    for hellos in ("firefox_hellos.json", "chrome_hellos.json"):
        names |= set(json.loads((native / hellos).read_text(encoding="utf-8"))["profiles"])
    for src, var in ((native / "third_party" / "tls-client" / "profiles" / "profiles.go", "var MappedTLSClients"),
                     (native / "main.go", "var extraProfiles")):
        text = src.read_text(encoding="utf-8")
        block = text[text.index(var):]
        block = block[:block.index("\n}")]
        names |= set(re.findall(r'"([^"]+)":', block))
    return names


def device_logs(given: list[str]) -> list[Path]:
    """The --device logs in a fixed order, the same however they are given: a capture's
    first connection is the one its entry shows. The names sort regardless of case; a
    log given twice (relative and absolute, in another letter case, through a link) is
    read once: the same file is the same device and inode, also where resolve() keeps
    the case as typed (macOS). Of a file given under several names (a hard link, another
    letter case), the name that sorts first is the one read, and its place in the order;
    a symbolic link counts as its target."""
    paths = sorted((Path(f).resolve() for f in given), key=lambda p: (p.name.casefold(), str(p).casefold(), str(p)))
    seen: set[object] = set()
    logs = []
    for path in paths:
        try:
            st = path.stat()
            key: object = (st.st_dev, st.st_ino) if st.st_ino else str(path)  # no file id: the path
        except OSError:
            key = str(path)  # reading it reports the error
        if key not in seen:
            seen.add(key)
            logs.append(path)
    return logs


def same_file(a: Path, b: Path) -> bool:
    """a and b are one file: also in another letter case, through a link or a hardlink.
    Where the file system reports no file id (st_ino 0), only the paths count."""
    try:
        sa, sb = a.stat(), b.stat()
    except OSError:  # one of them does not exist yet
        return a.resolve() == b.resolve()
    if sa.st_ino and sb.st_ino:
        return os.path.samestat(sa, sb)
    return a.resolve() == b.resolve()


def python_list_text(text: str, names: list[str]) -> str:
    """tamamo/profiles.py (text) with names in HTTP3_FINGERPRINTS (warnings and checks on
    the Python side), between its begin and end lines; ValueError unless there is
    exactly one of each, in that order."""
    begin, end = FINGERPRINTS_BEGIN, FINGERPRINTS_END
    if text.count(begin) != 1 or text.count(end) != 1 or text.index(begin) > text.index(end):
        raise ValueError(f"HTTP3_FINGERPRINTS needs one line {begin.strip()!r} and, after it, one line {end!r} "
                         f"(found {text.count(begin)} and {text.count(end)})")
    head, rest = text.split(begin)
    _, tail = rest.split(end)
    lines, line = [], "   "
    for name in names:
        item = f' "{name}",'
        if len(line) + len(item) > 100:
            lines.append(line)
            line = "   "
        line += item
    lines.append(line)
    body = "HTTP3_FINGERPRINTS: Final[frozenset[str]] = frozenset({\n" + "\n".join(lines) + "\n})\n"
    return head + begin + body + end + tail


def write_files(texts: dict[Path, str]) -> None:
    """Write the files all or none: each goes to a temporary file in its directory
    first, then replaces the file (os.replace); if a replace fails, the files replaced
    before it get their old contents back and the temporary files are removed. An
    OSError (a directory that cannot be written to) stops the run with its reason."""
    for path in texts:
        if path.exists() and not os.access(path, os.W_OK):
            sys.exit(f"{path}: the file is read-only; nothing written")
    temps: dict[Path, str] = {}
    replaced: list[tuple[Path, bytes | None]] = []
    current = next(iter(texts))
    try:
        for path, text in texts.items():
            current = path
            fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
            temps[path] = temp
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            # mkstemp makes the file private (0600): keep the mode of the file it replaces
            os.chmod(temp, stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644)
        for path, temp in temps.items():
            current = path
            old = path.read_bytes() if path.exists() else None
            os.replace(temp, path)
            replaced.append((path, old))
    except BaseException as error:
        restored = True
        for path, old in reversed(replaced):
            try:
                if old is None:
                    path.unlink(missing_ok=True)
                else:
                    path.write_bytes(old)
            except OSError as e:
                restored = False
                print(f"{path}: could not put the old contents back: {e}", file=sys.stderr)
        left = False
        for temp in temps.values():
            try:
                if os.path.exists(temp):
                    os.chmod(temp, 0o600)  # a read-only copy of the mode cannot be removed on Windows
                    os.unlink(temp)
            except OSError as e:
                left = True
                print(f"{temp}: could not remove the temporary file: {e}", file=sys.stderr)
        if isinstance(error, OSError) and restored:
            sys.exit(f"{current}: {error.strerror or error}; nothing written"
                     + (" (a temporary file named above is left)" if left else ""))
        raise


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("captures", nargs="?")
    ap.add_argument("--device", action="append", default=[], help="a device_capture.py log (JSONL)")
    ap.add_argument("--peer", help="with --device: only this client address")
    ap.add_argument("--only", action="append", default=[],
                    help="with --merge: rebuild only this capture, or the capture of this profile (repeatable), "
                         "with the lenders it takes from (SAME_STACK, COMPOSED), and its profiles; the other "
                         "captures and profiles are kept from --out")
    ap.add_argument("--out", default=str(DEFAULT_OUT),
                    help="the file to write (default: %(default)s); tamamo/profiles.py HTTP3_FINGERPRINTS is "
                         "written only with the default")
    ap.add_argument("--merge", action="store_true",
                    help="add the captures to the existing --out file (same name: replaced) instead of starting anew")
    args = ap.parse_args()
    if args.only and not args.merge:
        ap.error("--only needs --merge: the other captures come from --out")
    # tamamo/profiles.py goes with the default --out only; its markers are checked
    # before anything is built or written
    python_text = None
    if same_file(Path(args.out), DEFAULT_OUT):
        python_text = PROFILES_PY.read_text(encoding="utf-8")
        try:
            python_list_text(python_text, [])
        except ValueError as e:
            sys.exit(f"{PROFILES_PY}: {e}; nothing written")
    stored = Path(args.out).read_text(encoding="utf-8") if args.merge else '{"captures": {}}'
    previous = json.loads(stored)["captures"]
    files = sorted(glob.glob(str(Path(args.captures) / "*.json"))) if args.captures else []
    if args.only:
        check_only(ap, args.only, previous, files, args.out)
    requested = {capture_of(n) for n in args.only}
    wanted = with_lenders(requested) if args.only else None
    groups: dict[str, list[dict]] = {}
    for f in files:
        stem = Path(f).stem
        name = re.sub(r"_\d$", "", stem)
        if wanted is not None and name not in wanted:
            continue
        cap = json.loads(Path(f).read_text(encoding="utf-8"))
        if not cap.get("ok") or not cap.get("connections") or "build" not in cap:
            continue
        if not cap["connections"][0]["tls"] or "raw_hello" not in cap["connections"][0]["tls"]:
            continue
        groups.setdefault(name, []).append(cap)
    built = {name: build(caps, name) for name, caps in groups.items()}
    if args.device:
        built |= {name: build(caps, name, device=True)
                  for name, caps in device_caps([str(p) for p in device_logs(args.device)], args.peer).items()
                  if wanted is None or name in wanted}
    if wanted is not None:
        # a composed capture is made of its sources: a lender from the inputs, a
        # written-out capture from --out (check_only) or, when named, from the inputs
        absent = sorted(n for n in wanted if n not in COMPOSED and n not in built)
        if absent:
            sys.exit(f"no capture of {', '.join(absent)} in the inputs "
                     f"({' '.join('--only ' + n for n in args.only)} builds "
                     f"{', '.join(sorted(wanted - set(COMPOSED)))})")
    for name in sorted(built):
        # a full run too: without the other capture of its stack, a capture would be
        # written without the parts it takes from it
        lender = SAME_STACK.get(name)
        parts = same_stack_parts(built[name]) if lender else []
        if parts and lender not in built and lender not in previous:
            sys.exit(f"{name} takes its {' and '.join(parts)} from {lender} (SAME_STACK), which is not "
                     f"in the inputs: pass the log with {lender}'s connections too")
    captures = previous | built
    # a client whose Destination Connection ID length varies in any capture picks it
    # at random: a few captures of one version may just happen to agree
    for family in {n.split("_")[0] for n in captures}:
        members = [c for n, c in captures.items() if n.split("_")[0] == family]
        if any(c["quic"]["dcid_len"] == 0 for c in members):
            for c in members:
                c["quic"]["dcid_len"] = 0
    # each capture that takes from others after those (a chain), whatever the order of
    # the tables
    composed = set()
    for name in taking_order():
        if name in COMPOSED and compose(captures, name):
            composed.add(name)
        if name in SAME_STACK:
            take_same_stack(captures, name)
    for name in LENDERS:
        captures.pop(name, None)
    known = known_profiles()
    profiles, missing = profile_map(captures, known)
    if wanted is not None:
        # only the named captures and their profiles change; the passes above work on
        # the parsed --out
        kept = json.loads(stored)
        rebuilt = {n: captures[n] for n in sorted(requested) if n in built or n in composed}
        drift = sorted(n for n in set(kept["captures"]) | set(captures)
                       if n not in requested and captures.get(n) != kept["captures"].get(n))
        captures = kept["captures"] | rebuilt
        fresh, missing = profile_map(captures, known)
        before = kept.get("profiles", {})
        # the profiles of the named captures, as they were and as they are now
        theirs = {p for p, e in [*before.items(), *fresh.items()] if e["capture"] in requested}
        full = profiles
        profiles = {p: e for p, e in before.items() if p not in theirs} | {p: fresh[p] for p in theirs if p in fresh}
        profile_drift = [f"{p} ({'added' if p not in before else 'removed' if p not in full else 'changed'})"
                         for p in sorted(set(before) | set(full)) if p not in theirs and full.get(p) != before.get(p)]
        # the summary accounts for every profile tamamo has: one whose capture is in the
        # file but that is not written (new in tamamo, of a capture not named) is listed
        unwritten = sorted(p for p in fresh if p not in profiles)
        for n in sorted(requested):
            users = sorted(p for p, e in profiles.items() if e["capture"] == n)
            used = f" (profiles {', '.join(users)})" if users else " (no profile)"
            if n not in rebuilt:
                print(f"{n}: not built{', kept as in ' + args.out if n in captures else ''}{used}")
                continue
            if n not in kept["captures"]:
                print(f"{n}: added{used}")
                continue
            # a rebuild from other logs may pick another first connection, or miss a
            # property (a rotation) that the entry had: say what moved
            old, new = kept["captures"][n], captures[n]
            moved = [f"{part}.{k}" for part in ("quic", "h3") for k in sorted(set(old[part]) | set(new[part]))
                     if old[part].get(k) != new[part].get(k)]
            moved += [k for k in sorted(set(old) | set(new)) if k not in ("quic", "h3") and old.get(k) != new.get(k)]
            print(f"{n}: {'changed ' + ', '.join(moved) if moved else 'unchanged'}{used}")
        changed = [f"{p} ({'added' if p not in before else 'removed' if p not in profiles else 'changed'})"
                   for p in sorted(theirs) if profiles.get(p) != before.get(p)]
        if changed:
            print(f"profiles: {', '.join(changed)}")
        for src in sorted(wanted):
            for dep in dependants(src):
                if dep not in requested and dep in captures:
                    print(f"{dep} takes from {src}, which this run rebuilds: add --only {dep} to rebuild it too",
                          file=sys.stderr)
        if drift:
            print(f"kept as in {args.out}; this rebuild would also change the captures: {', '.join(drift)}",
                  file=sys.stderr)
        if profile_drift:
            print(f"kept as in {args.out}; this rebuild would also change the profiles (PROFILE_SOURCES, "
                  f"the native profile lists): {', '.join(profile_drift)}", file=sys.stderr)
    out = {"format": "tamamo.h3profiles", "version": 1, "captures": captures, "profiles": profiles}
    # the files themselves, not links to them: os.replace would replace the link. An
    # --out that is the default file under another name (a hard link, another letter
    # case) writes the default file, which goes with tamamo/profiles.py
    target = DEFAULT_OUT if python_text is not None else Path(args.out)
    texts = {target.resolve(): json.dumps(out, indent=1, sort_keys=True) + "\n"}
    if python_text is not None:
        texts[PROFILES_PY.resolve()] = python_list_text(python_text, sorted(profiles))
    write_files(texts)
    if python_text is None:
        print(f"HTTP3_FINGERPRINTS not written to {PROFILES_PY}: --out is not the default {DEFAULT_OUT}")
    print(f"{target}: {len(captures)} captures, {len(profiles)} profiles; no capture for: {', '.join(missing) or '-'}"
          + (f"; not written under --only: {', '.join(unwritten) or '-'}" if wanted is not None else ""))


if __name__ == "__main__":
    main()
