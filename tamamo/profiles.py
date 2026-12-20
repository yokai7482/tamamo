from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Final, Literal, TypeAlias, get_args

from ._headers import Headers
from difflib import get_close_matches
from urllib.parse import urlsplit

# every profile name; type checkers read the Literal, code uses ALL_IDENTIFIERS
ClientIdentifier: TypeAlias = Literal[
    "chrome_103", "chrome_104", "chrome_105", "chrome_106", "chrome_107", "chrome_108", "chrome_109", "chrome_110", "chrome_111", "chrome_112", "chrome_116_PSK", "chrome_116_PSK_PQ", "chrome_117", "chrome_120", "chrome_124", "chrome_130_PSK", "chrome_131", "chrome_131_PSK", "chrome_133", "chrome_133_PSK", "chrome_144", "chrome_144_PSK", "chrome_146", "chrome_146_PSK", "chrome_150", "chrome_150_PSK", "chrome_152", "chrome_152_PSK", "brave_146", "brave_146_PSK", "safari_15_6_1", "safari_16_0", "safari_ipad_15_6", "safari_ios_15_5", "safari_ios_15_6", "safari_ios_16_0", "safari_ios_17_0", "safari_ios_18_0", "safari_ios_18_5", "safari_ios_26_0", "firefox_102", "firefox_104", "firefox_105", "firefox_106", "firefox_108", "firefox_110", "firefox_117", "firefox_120", "firefox_123", "firefox_132", "firefox_133", "firefox_135", "firefox_146_PSK", "firefox_147", "firefox_147_PSK", "firefox_148", "opera_89", "opera_90", "opera_91", "zalando_android_mobile", "zalando_ios_mobile", "nike_ios_mobile", "nike_android_mobile", "cloudscraper", "mms_ios", "mms_ios_1", "mms_ios_2", "mms_ios_3", "mesh_ios", "mesh_ios_1", "mesh_ios_2", "mesh_android", "mesh_android_1", "mesh_android_2", "confirmed_ios", "confirmed_android", "okhttp4_android_7", "okhttp4_android_8", "okhttp4_android_9", "okhttp4_android_10", "okhttp4_android_11", "okhttp4_android_12", "okhttp4_android_13",
    # extra profiles implemented in the native adapter (not upstream v1.16.0)
    "edge_99", "edge_101", "edge_131", "edge_latest",
    # Chrome on Android emulators (native/chrome_hellos.json): Chrome 113, and Chrome 69 to
    # 91 with the TLS and HTTP/2 of Android
    "chrome_113", "chrome_69_android", "chrome_74_android", "chrome_83_android", "chrome_91_android",
    # --- captured releases begin --- (scripts/browser_update.py: Chrome, Firefox, Edge,
    # Brave and Opera releases after upstream's newest, from native/chrome_hellos.json and
    # firefox_hellos.json)
    "chrome_160", "chrome_160_PSK",
    "firefox_159", "firefox_161", "firefox_162",
    "edge_159",
    "brave_159", "brave_159_PSK",
    "opera_142",
    # --- captured releases end ---
    "tor_145",
    "safari_macos_17_0", "safari_macos_18_0", "safari_macos_26_0", "safari_macos_26_6", "safari_macos_27_2",
    "safari_macos_26_6_on_15",
    "safari_ios_16_7", "safari_ios_26_7", "safari_ios_27_2",
    "chrome_ios_26_7", "chrome_ios_27_2",
    "cfnetwork_ios_16_7", "cfnetwork_ios_26_7", "cfnetwork_ios_27_2",
    "okhttp4_android_14", "okhttp4_android_15", "okhttp4_android_16",
    "conscrypt_android_latest", "okhttp4_conscrypt",
    "urlconnection_android_7", "urlconnection_android_8", "urlconnection_android_9", "urlconnection_android_10",
    "urlconnection_android_11", "urlconnection_android_12", "urlconnection_android_13", "urlconnection_android_14",
    "urlconnection_android_15", "urlconnection_android_16",
]
ALL_IDENTIFIERS: Final[tuple[str, ...]] = get_args(ClientIdentifier)

ClientOs: TypeAlias = Literal["windows", "android", "ios", "macos"]
ALL_CLIENT_OS: Final[tuple[str, ...]] = ("windows", "android", "ios", "macos")

# HTTP layer of a session: "okhttp" = okhttp 4.x BridgeInterceptor semantics
# (header order/case, Host, Connection: Keep-Alive, Accept-Encoding: gzip, Cookie,
# User-Agent: okhttp/4.12.0, 5 idle connections x 5 min), "urlconnection" = Android's
# HttpURLConnection (the platform's okhttp 2.7.5 fork: Canonical-Case headers, the
# Dalvik User-Agent, Host, Connection: Keep-Alive, Accept-Encoding: gzip, Cookie,
# a form Content-Type for bodies; no 307/308 after POST, no http <-> https redirects),
# "raw" = the headers exactly as given plus whatever the Go transport adds.
HeaderStyle: TypeAlias = Literal["okhttp", "urlconnection", "raw"]
ALL_HEADER_STYLES: Final[tuple[str, ...]] = ("okhttp", "urlconnection", "raw")
# profiles whose HTTP client is okhttp: header_style defaults to "okhttp"
OKHTTP_IDENTIFIERS: Final[frozenset[str]] = frozenset(
    {"okhttp4_conscrypt", "conscrypt_android_latest"} | {f"okhttp4_android_{v}" for v in range(7, 17)})
# Android's HttpURLConnection (URL.openConnection): header_style defaults to "urlconnection"
# mesh_android_2 (upstream) has the ClientHello of HttpURLConnection on Android 9: the
# same JA3, extension order and http/1.1-only ALPN as the API 28 emulator
URLCONNECTION_IDENTIFIERS: Final[frozenset[str]] = frozenset(
    {f"urlconnection_android_{v}" for v in range(7, 17)} | {"mesh_android_2"})
# Android release of the HttpURLConnection profiles whose name does not carry it
_URLCONNECTION_RELEASE: Final[dict[str, int]] = {"mesh_android_2": 9}

# Dalvik User-Agent (System.getProperty("http.agent")) of HttpURLConnection, per Android
# release: a Pixel of that release on its last security build
DALVIK_DEVICES: Final[dict[int, str]] = {
    7: "7.0; Nexus 5X Build/NRD90M", 8: "8.0.0; Pixel Build/OPD1.170816.004",
    9: "9; Pixel 2 Build/PQ3A.190801.002", 10: "10; Pixel 3 Build/QQ3A.200805.001",
    11: "11; Pixel 4a Build/RQ3A.211001.001", 12: "12; Pixel 5 Build/SQ3A.220705.003.A1",
    13: "13; Pixel 6 Build/TQ3A.230901.001", 14: "14; Pixel 7 Build/AP2A.240805.005",
    15: "15; Pixel 8 Build/BP1A.250505.005", 16: "16; Pixel 9 Build/BP2A.250605.031.A2",
}


def dalvik_user_agent(identifier: str) -> str:
    """HttpURLConnection's User-Agent for the Android release of ``identifier``
    (``*_android_<N>``); the newest release for other profiles."""
    match = re.search(r"_android_(\d+)$", identifier)
    version = _URLCONNECTION_RELEASE.get(identifier) or (int(match.group(1)) if match else 0)
    if version not in DALVIK_DEVICES: version = max(DALVIK_DEVICES)
    return f"Dalvik/2.1.0 (Linux; U; Android {DALVIK_DEVICES[version]})"


# HTTP/3: profiles whose QUIC handshake and HTTP/3 layer come from captures of the
# real browser (native/h3profiles.json; Edge/Brave use the Chromium of the same major
# version). Generated by scripts/h3_profiles.py - do not edit by hand.
# --- HTTP3_FINGERPRINTS begin ---
HTTP3_FINGERPRINTS: Final[frozenset[str]] = frozenset({
    "brave_146", "brave_146_PSK", "brave_159", "brave_159_PSK", "cfnetwork_ios_16_7",
    "cfnetwork_ios_26_7", "cfnetwork_ios_27_2", "chrome_103", "chrome_104", "chrome_105",
    "chrome_106", "chrome_107", "chrome_108", "chrome_109", "chrome_110", "chrome_111",
    "chrome_112", "chrome_113", "chrome_116_PSK", "chrome_116_PSK_PQ", "chrome_117", "chrome_120",
    "chrome_124", "chrome_130_PSK", "chrome_131", "chrome_131_PSK", "chrome_133", "chrome_133_PSK",
    "chrome_144", "chrome_144_PSK", "chrome_146", "chrome_146_PSK", "chrome_150", "chrome_150_PSK",
    "chrome_152", "chrome_152_PSK", "chrome_160", "chrome_160_PSK", "chrome_ios_26_7",
    "chrome_ios_27_2", "edge_101", "edge_131", "edge_159", "edge_99", "edge_latest", "firefox_102",
    "firefox_104", "firefox_105", "firefox_106", "firefox_108", "firefox_110", "firefox_117",
    "firefox_120", "firefox_123", "firefox_132", "firefox_133", "firefox_135", "firefox_146_PSK",
    "firefox_147", "firefox_147_PSK", "firefox_148", "firefox_159", "firefox_161", "firefox_162",
    "opera_142", "opera_89", "opera_90", "opera_91", "safari_ios_16_0", "safari_ios_16_7",
    "safari_ios_17_0", "safari_ios_18_0", "safari_ios_18_5", "safari_ios_26_0", "safari_ios_26_7",
    "safari_ios_27_2", "safari_macos_18_0", "safari_macos_26_0", "safari_macos_26_6",
    "safari_macos_26_6_on_15", "safari_macos_27_2",
})
# --- HTTP3_FINGERPRINTS end ---

# Clients that never speak HTTP/3: http_version="3" is rejected for them.
NO_HTTP3: Final[dict[str, str]] = {
    **{f"okhttp4_android_{v}": "OkHttp 4 has no HTTP/3" for v in range(7, 17)},
    "okhttp4_conscrypt": "OkHttp 4 has no HTTP/3",
    "conscrypt_android_latest": "OkHttp 4 has no HTTP/3",
    "cloudscraper": "cloudscraper (Python requests) has no HTTP/3",
    "tor_145": "Tor Browser turns HTTP/3 off (network.http.http3.enable=false) and Tor carries no UDP",
    **{f"chrome_{v}_android": f"Chrome {v} speaks Google QUIC, not HTTP/3" for v in (69, 74, 83)},
    "chrome_91_android": "Chrome 91 speaks draft HTTP/3 (h3-29) and Google QUIC, not HTTP/3 (RFC 9114)",
    **{name: "HttpURLConnection speaks HTTP/1.1 only" for name in URLCONNECTION_IDENTIFIERS},
}
# Clients that never speak HTTP/2: http_version="2" is rejected for them.
NO_HTTP2: Final[dict[str, str]] = {
    name: "HttpURLConnection offers only http/1.1 in ALPN (HttpsHandler)" for name in URLCONNECTION_IDENTIFIERS}


# TLS session resumption by default (Session(tls_resumption=None)): what the real client does
# on its second connection to a host. Chrome, Edge, Brave, Opera and Firefox resume TLS 1.3
# sessions (pre_shared_key, captured on Chrome 160 and Firefox 162); so do Android's Conscrypt
# and OkHttp on it (Android 16 emulator, Chrome 133 and Conscrypt). Safari, WKWebView and
# CFNetwork offered no session in any capture (iPhone on iOS 16.7, 26.7 and 27.2, macOS 26,
# the iOS Simulator): Chrome on iOS and the iOS apps go through them. Tor Browser turns
# resumption off (security.ssl.disable_session_identifiers), and Python requests (cloudscraper)
# never hands a session back to OpenSSL.
_RESUMING_PREFIXES = ("chrome_", "brave_", "opera_", "edge_", "firefox_", "okhttp4_", "conscrypt_")


def resumes_by_default(identifier: str) -> bool:
    """Whether the profile resumes TLS sessions unless ``tls_resumption=`` says otherwise."""
    if identifier.startswith(("chrome_ios_", "safari_", "cfnetwork_", "tor_", "mms_")) or identifier == "cloudscraper":
        return False
    # okhttp and HttpURLConnection on Android 8.0 (API 26 emulator) never offered a
    # session, though the server issued tickets; Android 7.0 and 9 did
    if identifier in ("okhttp4_android_8", "urlconnection_android_8"):
        return False
    return identifier.startswith(_RESUMING_PREFIXES) or "_android" in identifier


def resolve_header_style(identifier: str, header_style: str | None = None) -> HeaderStyle:
    """None -> "okhttp" for okhttp profiles, "urlconnection" for HttpURLConnection
    profiles, "raw" otherwise."""
    if header_style is None or header_style == "":
        if identifier in URLCONNECTION_IDENTIFIERS: return "urlconnection"
        return "okhttp" if identifier in OKHTTP_IDENTIFIERS else "raw"
    normalized = str(header_style).lower()
    if normalized in ALL_HEADER_STYLES:
        return normalized  # type: ignore[return-value]
    raise ValueError(f"unknown header_style {header_style!r}; expected one of: {', '.join(ALL_HEADER_STYLES)}")


class Profiles:
    LATEST_CHROME = "chrome_160"
    CHROME_160 = "chrome_160"
    CHROME_152 = "chrome_152"
    CHROME_150 = "chrome_150"
    CHROME_144 = "chrome_144"
    LATEST_FIREFOX = "firefox_162"
    FIREFOX_162 = "firefox_162"
    FIREFOX_161 = "firefox_161"
    FIREFOX_159 = "firefox_159"
    FIREFOX_148 = "firefox_148"
    LATEST_SAFARI_MACOS = "safari_macos_27_2"
    LATEST_SAFARI_IOS = "safari_ios_27_2"
    SAFARI_IOS_27_2 = "safari_ios_27_2"
    SAFARI_IOS_26_7 = "safari_ios_26_7"
    SAFARI_IOS_26_0 = "safari_ios_26_0"
    LATEST_CHROME_IOS = "chrome_ios_27_2"
    LATEST_CFNETWORK_IOS = "cfnetwork_ios_27_2"

for _name in ALL_IDENTIFIERS:
    setattr(Profiles, _name.upper(), _name)


def find(value: str) -> list[str]:
    value = value.lower()
    return [item for item in ALL_IDENTIFIERS if value in item.lower()]


def validate(value: str | None) -> str:
    if value is None or value == "":
        return Profiles.LATEST_CHROME
    if value in ALL_IDENTIFIERS:
        return value
    matches = get_close_matches(value, ALL_IDENTIFIERS, n=3, cutoff=0.35)
    raise ValueError(f"unknown client_identifier {value!r}; did you mean: {', '.join(matches)}")


def _android_only(identifier: str) -> bool:
    """chrome_*_android: Chrome versions captured on Android emulators only."""
    return identifier.startswith("chrome_") and identifier.endswith("_android")


def validate_os(value: str | ClientOs | None, identifier: str) -> ClientOs:
    """Resolve client OS; None derives a sensible default from the identifier family."""
    if value is None or value == "":
        if "_ios" in identifier or identifier.endswith("_ios") or "ipad" in identifier:
            return "ios"
        if "_android" in identifier or "conscrypt" in identifier:
            return "android"
        if identifier in ("safari_15_6_1", "safari_16_0") or identifier.startswith("safari_macos"):
            return "macos"
        return "windows"
    normalized = str(value).lower()
    if normalized in ALL_CLIENT_OS and normalized != "android" and _android_only(identifier):
        raise ValueError(f"client_os={value!r} with {identifier!r}: its ClientHello is that of Chrome on "
                         "Android, captured on Android only; use client_os='android' or a desktop chrome_* profile")
    if normalized in ALL_CLIENT_OS:
        return normalized  # type: ignore[return-value]
    raise ValueError(f"unknown client_os {value!r}; expected one of: {', '.join(ALL_CLIENT_OS)}")


def _major(identifier: str, family: str) -> str:
    rest = identifier[len(family):].lstrip("_")
    parts = [piece for piece in rest.split("_") if piece.isdigit()]
    return parts[0] if parts else "120"


def _android_platform(major: int) -> str:
    # Chromium's UA reduction froze the Android version and device model at "Android 10; K"
    # in Chrome 110 (phase 6, shipped through field trials: Chrome 113 on an emulator
    # without a trial seed still sent "Android 14; sdk_gphone64_x86_64", Chrome 120 and
    # later reduce it by default). Chrome 101-109 sent the real version and model, with
    # the minor version already "0.0.0" (emulator capture of Chrome 109). Older versions:
    # a phone of their time; up to Chrome 69 the UA also had the build ID (emulator
    # captures: Chrome 69 "Build/NYC", Chrome 74 none).
    if major >= 110:
        return "Android 10; K"
    if major >= 105:
        return "Android 13; Pixel 7"
    if major >= 101:
        return "Android 12; Pixel 6"
    if major >= 87:
        return "Android 11; Pixel 5"
    if major >= 78:
        return "Android 10; Pixel 4"
    if major >= 70:
        return "Android 9; Pixel 3"
    return "Android 9; Pixel 2 Build/PPR2.180905.005"


# the full version in the UA before Chromium 101 froze it at <major>.0.0.0: the builds
# of the chrome_*_android captures
_CHROME_BUILDS: Final[dict[int, str]] = {69: "69.0.3497.100", 74: "74.0.3729.185", 83: "83.0.4103.106",
                                         91: "91.0.4472.114"}


def _chrome_version(major: int) -> str:
    return _CHROME_BUILDS.get(major, f"{major}.0.0.0")


# client_os="android" also changes the TLS layer of these profiles: Chrome 124 on
# Android offered no X25519Kyber768 key share, over TCP and QUIC (Android 15 emulator),
# and pads small hellos; the native side builds that hello as "chrome_124_android"
_ANDROID_TLS: Final[dict[str, str]] = {"chrome_124": "chrome_124_android"}


def _native_identifier(identifier: str, client_os: "str | None") -> str:
    """The profile name the native side builds for ``identifier`` on ``client_os``."""
    return _ANDROID_TLS.get(identifier, identifier) if client_os == "android" else identifier


def _chrome_ua(identifier: str, os_name: str) -> str:
    major = _major(identifier, "chrome" if not identifier.startswith("brave") else "brave")
    if os_name == "ios":
        return f"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/{major}.0.0.0 Mobile/15E148 Safari/604.1"
    if os_name == "android":
        return (f"Mozilla/5.0 (Linux; {_android_platform(int(major))}) AppleWebKit/537.36 (KHTML, like Gecko) "
                f"Chrome/{_chrome_version(int(major))} Mobile Safari/537.36")
    if os_name == "macos":
        return (f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
                f"Chrome/{_chrome_version(int(major))} Safari/537.36")
    return (f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
            f"Chrome/{_chrome_version(int(major))} Safari/537.36")


# Sec-CH-UA: Chromium's GenerateBrandVersionList (components/embedder_support/
# user_agent_utils.cc). The GREASE brand, its version and the order of the three
# brands are fixed per major version (the seed). Checked against captures of
# Chromium 99-152 and Opera 89-91 (2026-11-20) and real Chrome 157:
#   91: ' Not;A Brand' v99, the browser, Chromium (Chrome 91 on an Android emulator);
#   89-90 and 92-95 are not captured and follow the 96-102 rule below;
#   <= 102: constant ' Not A;Brand' v99 first, then Chromium, then the browser
#   103: '<c>Not<c>A<c>Brand' v99; 104: the older permuted ' Not A;Brand' (as Chrome 104
#   and Opera 90 = Chromium 104 shipped); 105+: 'Not<c>A<c>Brand' with v 8/99/24.
_GREASE_CHARS = (" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_")
_GREASE_VERSIONS = ("8", "99", "24")
_BRAND_ORDERS = ((0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0))


def sec_ch_ua(major: int, brand: str | None = "Google Chrome", brand_version: str | None = None) -> str:
    """The Sec-CH-UA header Chromium ``major`` sends (``brand`` None: a plain Chromium build)."""
    version = str(major)
    chromium = ("Chromium", version)
    branded = (brand, brand_version or version) if brand else None
    if major == 91:
        # Chrome 91 on the Android 12 emulator
        items = [(" Not;A Brand", "99")] + ([branded] if branded else []) + [chromium]
    elif major <= 102:
        items = [(" Not A;Brand", "99"), chromium] + ([branded] if branded else [])
    else:
        order = _BRAND_ORDERS[major % 6]

        def c(i: int) -> str:
            return _GREASE_CHARS[(major + i) % len(_GREASE_CHARS)]

        if major == 103:
            grease = (f"{c(0)}Not{c(1)}A{c(2)}Brand", "99")
        elif major == 104:
            old = (" ", " ", ";")
            grease = (f"{old[order[0]]}Not{old[order[1]]}A{old[order[2]]}Brand", "99")
        else:
            grease = (f"Not{c(0)}A{c(1)}Brand", _GREASE_VERSIONS[major % 3])
        items = [grease, chromium, branded] if branded else [grease, chromium]
        placed: list = [None] * len(items)
        if branded:
            for slot, item in zip(order, items):
                placed[slot] = item
        else:
            placed[major % 2], placed[(major + 1) % 2] = grease, chromium
        items = placed
    return ", ".join(f'"{name}";v="{ver}"' for name, ver in items)


def _chromium_accept(major: int) -> str:
    # signed-exchange q=0.9 until Chromium 109, image/jxl from Chromium 155 (captures:
    # 154 without, 155, 156 and 160 with). Older (Android emulator captures): Chrome 69
    # without signed-exchange, 74 with it and no q, 83 with q=0.9 and no image/avif, 91 with it
    if major < 73:
        return "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8"
    if major < 79:
        return ("text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,"
                "application/signed-exchange;v=b3")
    q = "0.7" if major >= 110 else "0.9"
    jxl = "image/jxl," if major >= 155 else ""
    avif = "image/avif," if major >= 85 else ""
    return (f"text/html,application/xhtml+xml,application/xml;q=0.9,{jxl}{avif}image/webp,image/apng,*/*;q=0.8,"
            f"application/signed-exchange;v=b3;q={q}")


def _chromium_encoding(major: int) -> str:
    # zstd from Chrome 123 (captures: 120 without, 124 with)
    return "gzip, deflate, br, zstd" if major >= 123 else "gzip, deflate, br"


def _chrome_headers(identifier: str, os_name: str) -> dict[str, str]:
    major = _major(identifier, "chrome" if not identifier.startswith("brave") else "brave")
    brand = sec_ch_ua(int(major))
    headers = {
        # HTTP/1.1 only (the HTTP/2 and HTTP/3 transports leave it out): Chrome sends it
        # right after Host
        "connection": "keep-alive",
        "sec-ch-ua": brand,
        "sec-ch-ua-mobile": "?1" if os_name == "android" else "?0",
        "sec-ch-ua-platform": {"windows": '"Windows"', "android": '"Android"', "macos": '"macOS"'}.get(os_name, '"Windows"'),
        "upgrade-insecure-requests": "1",
        "user-agent": _chrome_ua(identifier, os_name),
        "accept": _chromium_accept(int(major)),
        "sec-fetch-site": "none",
        "sec-fetch-mode": "navigate",
        "sec-fetch-user": "?1",
        "sec-fetch-dest": "document",
        "accept-encoding": _chromium_encoding(int(major)),
        "accept-language": "en-US,en;q=0.9",
    }
    if os_name == "ios":
        # Chrome on iOS is WebKit-based: no client hints, CriOS UA, WebKit's Fetch
        # Metadata and order (iPhone captures of CriOS 159; chrome_ios_* also match
        # its TLS, HTTP/2 and HTTP/3); "connection" goes out over HTTP/1.1 only
        return {"sec-fetch-dest": "document",
                "user-agent": _chrome_ua(identifier, os_name),
                "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "sec-fetch-site": "none",
                "sec-fetch-mode": "navigate",
                "accept-language": "en-US,en;q=0.9",
                "priority": "u=0, i",
                "accept-encoding": "gzip, deflate, br",
                "connection": "keep-alive"}
    # before Chrome 89 no client hints, before 93 no sec-ch-ua-platform, before 76 no Fetch
    # Metadata, before 80 no sec-fetch-dest (emulator captures of Chrome 69, 74, 83, 91)
    m = int(major)
    drop = (["sec-ch-ua", "sec-ch-ua-mobile"] if m < 89 else []) + (["sec-ch-ua-platform"] if m < 93 else []) + \
        (["sec-fetch-site", "sec-fetch-mode", "sec-fetch-user"] if m < 76 else []) + (["sec-fetch-dest"] if m < 80 else [])
    for name in drop:
        del headers[name]
    # Android keeps upgrade-insecure-requests and, for a typed navigation, sec-fetch-user
    # (real Chrome 99 and 131 on phones, curl-impersonate signatures; the emulator captures
    # of Chrome 109-133 have upgrade-insecure-requests in the same place, their intent
    # navigations are cross-site and without a user gesture, so no sec-fetch-user)
    return headers


def _brave_headers(identifier: str, os_name: str) -> dict[str, str]:
    headers = _chrome_headers(identifier, os_name)
    major = _major(identifier, "brave")
    if "sec-ch-ua" in headers:
        headers["sec-ch-ua"] = sec_ch_ua(int(major), "Brave")
    # Brave turns signed exchanges off and sends Global Privacy Control after Accept
    # (Brave 1.101.67 = Chromium 159; both Brave defaults since 2021). Its Accept-Language
    # carries a q for the second language drawn per site and session (0.5 and 0.9 in
    # the same build); Chrome's 0.9 is one of them.
    out: dict[str, str] = {}
    for name, value in headers.items():
        if name == "accept":
            out[name] = re.sub(r",application/signed-exchange;v=b3(;q=0\.\d)?", "", value)
            out["sec-gpc"] = "1"
        else:
            out[name] = value
    return out


# Opera: (Chromium version, Opera version, Sec-CH-UA) of the release builds (captures,
# 2026-11-20; Opera 142: 2026-12-19). Opera seeds the brand list with its own major
# version; the User-Agent has the versions of the capture (Opera 89 and 90 the full ones,
# Opera 91 Chromium's reduced to <major>.0.0.0, Opera 142 both reduced). A version missing
# here falls back to an
# approximation (Chromium's list seeded with the Chromium major, Opera 142 = Chromium 159);
# scripts/browser_update.py writes the entry of a captured release.
_OPERA_BUILDS = {
    "89": ("103.0.5060.134", "89.0.4447.83", '"Opera";v="89", "Chromium";v="103", "_Not:A-Brand";v="24"'),
    "90": ("104.0.5112.102", "90.0.4480.84", '" Not A;Brand";v="99", "Chromium";v="104", "Opera";v="90"'),
    "91": ("105.0.0.0", "91.0.4516.77", '"Not-A.Brand";v="99", "Opera";v="91", "Chromium";v="105"'),
    "142": ("159.0.0.0", "142.0.0.0", '"Opera";v="142", "Not/A)Brand";v="8", "Chromium";v="159"'),
}


def _opera_chromium(major: str) -> str:
    return f"{int(major) + (17 if int(major) >= 142 else 14)}.0.0.0"


def _opera_headers(identifier: str, os_name: str) -> dict[str, str]:
    major = _major(identifier, "opera")
    chromium, opera, brands = _OPERA_BUILDS.get(major, (_opera_chromium(major), f"{major}.0.0.0", None))
    chromium_major = chromium.split(".")[0]
    headers = _chrome_headers(f"chrome_{chromium_major}", os_name)
    if "sec-ch-ua" in headers:
        headers["sec-ch-ua"] = brands or sec_ch_ua(int(chromium_major), "Opera", major)
    ua = _chrome_ua(f"chrome_{chromium_major}", os_name).replace(f"Chrome/{_chrome_version(int(chromium_major))}",
                                                                 f"Chrome/{chromium}")
    headers["user-agent"] = ua + f" OPR/{opera}"
    return headers


def _firefox_ua(identifier: str, os_name: str) -> str:
    version = _major(identifier, "firefox")
    # Firefox 110-119 froze the rv: token at 109.0 (captures of 110 and 117)
    rv = "109.0" if 110 <= int(version) <= 119 else f"{version}.0"
    if os_name == "android":
        return f"Mozilla/5.0 (Android 10; Mobile; rv:{rv}) Gecko/{version}.0 Firefox/{version}.0"
    if os_name == "ios":
        return f"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/{version}.0 Mobile/15E148 Safari/605.1.15"
    if os_name == "macos":
        return f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:{rv}) Gecko/20100101 Firefox/{version}.0"
    return f"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{rv}) Gecko/20100101 Firefox/{version}.0"


def _firefox_headers(identifier: str, os_name: str) -> dict[str, str]:
    # captures of Firefox 102-161 over HTTP/1.1 and HTTP/2 (2026-11-20, 2026-12-03); "te: trailers"
    # goes out over HTTP/2 only (the session adds it there, see FIREFOX_H2_EXTRA)
    version = int(_major(identifier, "firefox"))
    if version >= 132:
        accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    elif version >= 128:
        accept = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/png,image/svg+xml,*/*;q=0.8"
    else:
        accept = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
    headers = {
        "user-agent": _firefox_ua(identifier, os_name),
        "accept": accept,
        "accept-language": "en-US,en;q=0.9" if version >= 147 else "en-US,en;q=0.5",
        "accept-encoding": "gzip, deflate, br, zstd" if version >= 128 else "gzip, deflate, br",
        "connection": "keep-alive",  # HTTP/1.1 only
        "upgrade-insecure-requests": "1",
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "none",
        "sec-fetch-user": "?1",
    }
    if version >= 128:
        headers["priority"] = "u=0, i"
    return headers


# Safari on iOS 26 and later: the UA freezes the OS version ("iPhone OS 18_6" on 26.0,
# "18_7" from 26.0.1 on), and Safari has its own version: iOS 26.7.x, the security
# branch after iOS 27, ships Safari 26.6.x, iOS 27.2.1 ships Safari 27.2. Captured on an
# iPhone (26.6.1, 26.7.3, 27.2.1); the 26.0 UA from real traffic (top-user-agents).
_SAFARI_IOS_UA: Final[dict[str, tuple[str, str]]] = {
    "safari_ios_16_7": ("16_7_16", "16.6.2"),  # iPhone 8: before iOS 26 the UA has the OS version; 16.7.8 had 16.6
    "safari_ios_26_0": ("18_6", "26.0"),
    "safari_ios_26_7": ("18_7", "26.6.3"),
    "safari_ios_27_2": ("18_7", "27.2"),
}


def _safari_version(identifier: str) -> tuple[str, str]:
    """(ua_token, pretty) e.g. ('18_5', '18.5'); desktop safaris map to their own.
    For iOS 26 and later ua_token is the frozen OS version and pretty Safari's own."""
    if identifier in _SAFARI_IOS_UA:
        return _SAFARI_IOS_UA[identifier]
    if identifier.startswith("safari_macos_"):
        digits = [p for p in identifier.replace("safari_macos_", "").split("_") if p.isdigit()]
        if digits:
            return ("_".join(digits[:2]), ".".join(digits[:2]))
        return ("17_5", "17.5")
    known = {"safari_15_6_1": ("15_6_1", "15.6.1"), "safari_16_0": ("16_0", "16.0"), "safari_ipad_15_6": ("15_6", "15.6")}
    if identifier in known: return known[identifier]
    digits = [piece for piece in identifier.split("_") if piece.isdigit()]
    if len(digits) >= 2: return ("_".join(digits[:2]), ".".join(digits[:2]))
    return ("17_5", "17.5")


def _safari_ua(identifier: str, os_name: str) -> str:
    ua_token, pretty = _safari_version(identifier)
    if os_name == "ios" or "_ios" in identifier or "ipad" in identifier:
        device = "iPad" if "ipad" in identifier else "iPhone"
        release = _safari_release(identifier)
        if identifier not in _SAFARI_IOS_UA and release >= (26, 0):
            # Safari 26 and later on iOS: the frozen OS version, as in _SAFARI_IOS_UA
            ua_token = "18_6" if release == (26, 0) else "18_7"
        return f"Mozilla/5.0 ({device}; CPU {'iPad' if device == 'iPad' else 'iPhone'} OS {ua_token} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{pretty} Mobile/15E148 Safari/604.1"
    if os_name == "windows":
        return f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{pretty} Safari/605.1.15"
    return f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{pretty} Safari/605.1.15"


def _safari_major(identifier: str) -> int:
    return _safari_release(identifier)[0]


def _safari_release(identifier: str) -> tuple[int, int]:
    """(major, minor) of the Safari a profile is, e.g. (26, 6); Chrome on iOS: its WebKit's."""
    pretty = _safari_version(_CHROME_IOS_SAFARI.get(identifier, identifier))[1]
    parts = [int(p) for p in pretty.split(".")[:2]]
    return parts[0], parts[1] if len(parts) > 1 else 0


# Safari 18 and later send Fetch Metadata and "priority" (over HTTP/1.1 too: the iOS
# Simulator and macOS captures of Safari 18.5 to 27.2).
SAFARI_FETCH_METADATA: Final[frozenset[str]] = frozenset(
    {"safari_ios_18_0", "safari_ios_18_5", "safari_ios_26_0", "safari_ios_26_7", "safari_ios_27_2",
     "safari_macos_18_0", "safari_macos_26_0", "safari_macos_26_6", "safari_macos_27_2",
     "safari_macos_26_6_on_15", "chrome_ios_26_7", "chrome_ios_27_2"})

# zstd in Accept-Encoding: the system decides, from iOS 26.4 (the iOS Simulator: 26.0.1
# to 26.2 send "gzip, deflate, br", 26.4 and 26.5 add zstd) and macOS 26 (Safari 26.6
# goes without on macOS 15.7.9, with it on macOS 26.6.1). A profile's Safari version
# stands for the system it ships with (safari_macos_18_0: macOS 15), so the profile's
# Safari release is compared, except for the profiles of a newer Safari on an older
# system in SAFARI_ON_OLDER_SYSTEM.
_SAFARI_ZSTD: Final[tuple[int, int]] = (26, 4)

# Safari 26.6 on macOS 15.7.9 (GitHub's macos-15-intel runner): macOS 15's network stack
# (the TLS, HTTP/2 and HTTP/3 of safari_macos_18_0) and no zstd, under Safari 26.6's UA.
SAFARI_ON_OLDER_SYSTEM: Final[frozenset[str]] = frozenset({"safari_macos_26_6_on_15"})


# Safari 16.4 to 17 sends Fetch Metadata, but no "priority" over HTTP/2 (iPhone 8
# capture of Safari 16.6, iOS 16.7.8; Safari 17.0 in the iOS 17.0 Simulator).
SAFARI_16_FETCH_METADATA: Final[frozenset[str]] = frozenset({"safari_ios_16_7", "safari_ios_17_0"})


def _safari_headers(identifier: str, os_name: str) -> dict[str, str]:
    accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    if identifier in SAFARI_16_FETCH_METADATA:
        # a navigation typed into the address bar, in the captured order
        return {
            "accept": accept,
            "sec-fetch-site": "none",
            "accept-encoding": "gzip, deflate, br",
            "sec-fetch-mode": "navigate",
            "user-agent": _safari_ua(identifier, os_name),
            "accept-language": "en-US,en;q=0.9",
            "sec-fetch-dest": "document",
            "connection": "keep-alive",
        }
    if identifier not in SAFARI_FETCH_METADATA:
        return {
            "user-agent": _safari_ua(identifier, os_name),
            "accept": accept,
            "accept-language": "en-US,en;q=0.9",
            "accept-encoding": "gzip, deflate, br",
            "connection": "keep-alive",
        }
    # a navigation typed into the address bar; WebKit's order (iPhone captures of
    # iOS 26.6.1-27.2.1 over HTTP/2 and HTTP/3; the iOS Simulator and macOS captures
    # the same over HTTP/1.1, see SAFARI_HEADER_ORDER); "connection" goes out over
    # HTTP/1.1 only
    ua = _chrome_ios_ua(identifier) if identifier.startswith("chrome_ios_") else _safari_ua(identifier, os_name)
    zstd = _safari_release(identifier) >= _SAFARI_ZSTD and identifier not in SAFARI_ON_OLDER_SYSTEM
    return {
        "sec-fetch-dest": "document",
        "user-agent": ua,
        "accept": accept,
        "sec-fetch-site": "none",
        "sec-fetch-mode": "navigate",
        "accept-language": "en-US,en;q=0.9",
        "priority": "u=0, i",
        "accept-encoding": "gzip, deflate, br, zstd" if zstd else "gzip, deflate, br",
        "connection": "keep-alive",
    }


# Chrome on iOS loads pages with WebKit over the system network stack: Safari's TLS,
# HTTP/2, HTTP/3 and headers of the same iOS version. Its UA carries the real iOS
# version and the CriOS build (iPhone captures, Chrome 159 on iOS 26.6.1-27.2.1).
CRIOS_VERSION: Final[str] = "159.0.8154.57"
_CHROME_IOS_SAFARI: Final[dict[str, str]] = {"chrome_ios_26_7": "safari_ios_26_7", "chrome_ios_27_2": "safari_ios_27_2"}
_CHROME_IOS_OS: Final[dict[str, str]] = {"chrome_ios_26_7": "26_7_3", "chrome_ios_27_2": "27_2_1"}


def _chrome_ios_ua(identifier: str) -> str:
    return (f"Mozilla/5.0 (iPhone; CPU iPhone OS {_CHROME_IOS_OS[identifier]} like Mac OS X) AppleWebKit/605.1.15 "
            f"(KHTML, like Gecko) CriOS/{CRIOS_VERSION} Mobile/15E148 Safari/604.1")


# URLSession (CFNetwork) in an iOS app: Safari's TLS, its own HTTP/2 preface and
# headers. The UA is "<app>/<build> CFNetwork/<version> Darwin/<kernel>"; set your
# app's name. Versions from iPhone captures (iOS 26.7.3, 27.2.1).
_CFNETWORK_IOS: Final[dict[str, tuple[str, str]]] = {
    "cfnetwork_ios_16_7": ("1410.1", "22.6.0"),
    "cfnetwork_ios_26_7": ("3860.700.2", "25.6.0"),
    "cfnetwork_ios_27_2": ("3896.200.61", "27.2.0"),
}


def _cfnetwork_headers(identifier: str) -> dict[str, str]:
    cfnetwork, darwin = _CFNETWORK_IOS[identifier]
    return {
        "accept": "*/*",
        "user-agent": f"App/1 CFNetwork/{cfnetwork} Darwin/{darwin}",
        "accept-language": "en-US,en;q=0.9",
        "accept-encoding": "gzip, deflate, br",
    }


def _okhttp_headers(identifier: str) -> dict[str, str]:
    return {"user-agent": "okhttp/4.12.0", "accept": "*/*", "accept-encoding": "gzip"}


def _ios_webview_ua() -> str:
    return "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"


def _app_headers(identifier: str, os_name: str) -> dict[str, str]:
    if os_name == "ios":
        return {"user-agent": _ios_webview_ua(), "accept": "*/*", "accept-encoding": "gzip, deflate, br", "accept-language": "en-US,en;q=0.9"}
    return {"user-agent": "okhttp/4.12.0", "accept": "*/*", "accept-encoding": "gzip"}


def _edge_headers(identifier: str, os_name: str) -> dict[str, str]:
    """Edge = Chromium TLS/headers + Edg/ UA suffix; sec-ch-ua brand replaced."""
    # edge_latest is Chromium 131 on the wire (native profile)
    edge_major = 131 if identifier == "edge_latest" else int(_major(identifier, "edge"))
    headers = _chrome_headers(f"chrome_{max(edge_major, 120)}", os_name)
    # Edge leaves JPEG XL out (Edge 159.0.4402.55)
    headers["accept"] = _chromium_accept(edge_major).replace("image/jxl,", "")
    headers["accept-encoding"] = _chromium_encoding(edge_major)
    if "sec-ch-ua" in headers:
        headers["sec-ch-ua"] = sec_ch_ua(edge_major, "Microsoft Edge")
    ua = headers["user-agent"]
    # replace Chrome/<v> brand in UA with Edge triplet
    if f" Chrome/" in ua:
        ua = re.sub(r"Chrome/\d+\.0\.0\.0", f"Chrome/{edge_major}.0.0.0", ua)
    headers["user-agent"] = ua + f" Edg/{edge_major}.0.0.0"
    return headers


def _tor_headers(identifier: str, os_name: str) -> dict[str, str]:
    """Tor Browser 14+ = Firefox ESR 128 TLS stack; standard Tor UA style."""
    headers = _firefox_headers("firefox_128", os_name)
    ua = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
    if os_name == "macos":
        ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0"
    headers["user-agent"] = ua
    return headers


def _wire_name(name: str) -> str:
    # Chromium sends its client hints in lowercase; everything else is Canonical-Case
    # (Brave's Global Privacy Control as Sec-GPC)
    if name.startswith("sec-ch-"):
        return name
    if name == "sec-gpc":
        return "Sec-GPC"
    return "-".join(part[:1].upper() + part[1:] for part in name.split("-"))


_BROWSER_PREFIXES = ("chrome_", "brave_", "opera_", "edge_", "firefox_", "tor_", "cloudscraper")
# WebKit and CFNetwork write Canonical-Case names over HTTP/1.1 (the iOS Simulator and
# macOS captures of Safari 18.5-27.2; URLSession, not captured over HTTP/1.1, takes
# the names Apple's API spells so)
_APPLE_PREFIXES = ("safari_", "cfnetwork_", "mms_")

# Firefox sends "te: trailers" last, over HTTP/2 only (captures of Firefox 102-148);
# Tor Browser's baseline goes without it.
FIREFOX_H2_EXTRA: Final[tuple[tuple[str, str], ...]] = (("te", "trailers"),)

# Where Firefox puts each header of a request: the slots of the headers a page or the
# network stack adds (Content-Type, Content-Length, Origin, Alt-Used, Referer, Cookie)
# between the profile's defaults. Measured with stock Firefox 102-161 over HTTP/1.1 and
# HTTP/2 (a navigation with Referer and cookies, a form POST, an Alt-Svc mapping);
# HTTP/2 drops host and connection and splits the cookie into one field per pair.
# Headers not listed follow, in the order they were set.
FIREFOX_HEADER_ORDER: Final[tuple[str, ...]] = (
    "host", "user-agent", "accept", "accept-language", "accept-encoding", "content-type", "content-length",
    "origin", "alt-used", "connection", "referer", "cookie", "upgrade-insecure-requests", "sec-fetch-dest",
    "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user", "priority", "te")


# Where Safari 18+ (and Chrome on iOS, which loads pages with WebKit) puts each
# header of a navigation: iPhone captures of iOS 26.6.1-27.2.1 over HTTP/2 and
# HTTP/3, the iOS Simulator (18.5-26.5) and macOS (Safari 26.6, 27.2) over HTTP/1.1
# too, where Host comes first and Connection last. Headers not listed follow, in the
# order they were set.
SAFARI_HEADER_ORDER: Final[tuple[str, ...]] = (
    "sec-fetch-dest", "user-agent", "accept", "referer", "sec-fetch-site", "sec-fetch-mode",
    "accept-language", "priority", "accept-encoding", "cookie", "connection")

# A reload (Cache-Control: max-age=0) orders the headers otherwise: Safari 18.5-26.5 in
# the iOS Simulator over HTTP/1.1, HTTP/2 and HTTP/3. Safari 18.0 in the iOS 18.0
# Simulator and Safari 26.6 and 27.2 on macOS 15 and 26 put Sec-Fetch-Site first.
SAFARI_RELOAD_HEADER_ORDER: Final[tuple[str, ...]] = (
    "accept", "sec-fetch-site", "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest", "cache-control",
    "accept-language", "priority", "accept-encoding", "cookie", "connection")
SAFARI_MACOS_RELOAD_HEADER_ORDER: Final[tuple[str, ...]] = (
    "sec-fetch-site", "accept", "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest", "cache-control",
    "accept-language", "priority", "accept-encoding", "cookie", "connection")
_SAFARI_RELOAD_SITE_FIRST: Final[frozenset[str]] = frozenset({"safari_ios_18_0"})

# The "priority" Safari 18+ gives a request by its destination (Sec-Fetch-Dest), the
# same over HTTP/1.1, HTTP/2 and HTTP/3: Safari 18.0-27.2 in the iOS Simulator, on
# iPhones (26.6.1-27.2.1) and on macOS 15 and 26. A favicon goes out at "u=3, i"
# (Sec-Fetch-Dest: image); other destinations are not recorded and keep "u=0, i".
SAFARI_PRIORITY_BY_DEST: Final[dict[str, str]] = {
    "document": "u=0, i", "style": "u=1, i", "script": "u=1, i", "empty": "u=3, i", "image": "u=5, i"}


def webkit_priority(identifier: str, os_name: str | None, headers: Mapping[str, str]) -> str | None:
    """The "priority" of a Safari 16+ or Chrome on iOS request with these headers, by
    its Sec-Fetch-Dest (SAFARI_PRIORITY_BY_DEST); None for other profiles and
    destinations. Safari 16 and 17 send it over HTTP/3 only (iPhone 8, iOS 16.7.8;
    the iOS 17.0 Simulator)."""
    if identifier not in SAFARI_FETCH_METADATA and identifier not in _SAFARI_16 \
            and not (os_name == "ios" and identifier.startswith("chrome_")):
        return None
    dest = next((v for k, v in headers.items() if k.lower() == "sec-fetch-dest"), None)
    return SAFARI_PRIORITY_BY_DEST.get(dest.strip().lower()) if isinstance(dest, str) else None

# Apple's network stack before iOS 18 takes the header order from a hash table: it
# depends on the set of headers (a Referer reorders the rest). The orders of Safari
# 16.6 over HTTP/2 (iPhone 8 capture, iOS 16.7.8), which Safari 17.0 sends too (the
# iOS 17.0 Simulator): a navigation typed into the address bar, a request with a
# Referer, a fetch() POST; and of Safari 17.0 with cookies: a request with a Referer,
# a POST, a reload. A request takes the order with exactly its headers, else the
# shortest one that has them all (an order not recorded: their order in it); over
# HTTP/3 the profile's fingerprint does the same with the HTTP/3 orders, which have
# "priority".
SAFARI_16_HEADER_ORDERS: Final[tuple[tuple[str, ...], ...]] = (
    ("accept", "sec-fetch-site", "accept-encoding", "sec-fetch-mode", "user-agent", "accept-language",
     "sec-fetch-dest"),
    ("accept", "sec-fetch-site", "sec-fetch-dest", "accept-language", "sec-fetch-mode", "user-agent", "referer",
     "accept-encoding"),
    ("content-type", "accept", "sec-fetch-site", "accept-language", "accept-encoding", "sec-fetch-mode", "origin",
     "user-agent", "referer", "content-length", "sec-fetch-dest"),
    ("accept", "sec-fetch-site", "cookie", "sec-fetch-dest", "accept-language", "sec-fetch-mode", "user-agent",
     "referer", "accept-encoding"),
    ("content-type", "accept", "sec-fetch-site", "accept-language", "accept-encoding", "sec-fetch-mode", "origin",
     "user-agent", "referer", "content-length", "sec-fetch-dest", "cookie"),
    ("accept", "sec-fetch-site", "accept-language", "accept-encoding", "sec-fetch-mode", "cache-control",
     "user-agent", "referer", "cookie", "sec-fetch-dest"),
)

# Over HTTP/1.1 the set takes in Host and Connection, and the orders change: Safari
# 17.0 in the iOS 17.0 Simulator (with cookies): a request with a Referer, a POST, a
# reload. Safari 16.6 is not recorded over HTTP/1.1; its HTTP/2 orders are 17.0's.
SAFARI_16_H1_HEADER_ORDERS: Final[tuple[tuple[str, ...], ...]] = (
    ("host", "sec-fetch-site", "accept-encoding", "cookie", "connection", "sec-fetch-mode", "accept", "user-agent",
     "referer", "sec-fetch-dest", "accept-language"),
    ("host", "accept", "sec-fetch-site", "accept-language", "accept-encoding", "sec-fetch-mode", "content-type",
     "origin", "user-agent", "referer", "content-length", "connection", "sec-fetch-dest", "cookie"),
    ("host", "sec-fetch-site", "accept-language", "accept-encoding", "sec-fetch-mode", "cache-control", "accept",
     "user-agent", "connection", "referer", "cookie", "sec-fetch-dest"),
)
_SAFARI_16: Final[frozenset[str]] = frozenset({"safari_ios_16_7", "safari_ios_17_0", "safari_ios_16_0"})


def orders_by_header_set(identifier: str) -> bool:
    """Whether the profile's header order depends on the set of headers (Safari 16 and 17,
    SAFARI_16_HEADER_ORDERS), a Cookie from the jar included."""
    return identifier in _SAFARI_16

# URLSession (CFNetwork) on iOS 16.7.8 over HTTP/2 (Shortcuts).
CFNETWORK_16_HEADER_ORDER: Final[tuple[str, ...]] = ("user-agent", "accept", "accept-language", "accept-encoding")


def pick_header_order(orders: tuple[tuple[str, ...], ...], names: list[str]) -> tuple[str, ...] | None:
    """The order with exactly these (known) header names, else the shortest that has
    them all, as their order in it; None if no order has them all."""
    known = {n for o in orders for n in o}
    have = {n.lower() for n in names} & known
    best = None
    for order in orders:
        if not have <= set(order):
            continue
        if len(order) == len(have):
            return order
        if best is None or len(order) < len(best):
            best = order
    return None if best is None else tuple(n for n in best if n in have)


# URLSession (CFNetwork) over HTTP/2; over HTTP/3 "priority" moves right after
# "accept" (the profile's HTTP/3 fingerprint does that).
CFNETWORK_HEADER_ORDER: Final[tuple[str, ...]] = (
    "accept", "user-agent", "priority", "accept-language", "accept-encoding")


# Safari's fetch() with a body (iPhone captures of POST from Safari and Chrome on iOS
# 26.6.1-27.2.1): another order than a navigation, content-length after sec-fetch-dest.
SAFARI_BODY_HEADER_ORDER: Final[tuple[str, ...]] = (
    "accept", "content-type", "sec-fetch-site", "origin", "sec-fetch-mode", "user-agent", "referer",
    "sec-fetch-dest", "content-length", "accept-language", "priority", "accept-encoding", "cookie", "connection")

# Safari on macOS puts Origin before Sec-Fetch-Site (Safari 26.6 on macOS 15.7.9 and
# 26.6.1, 27.2 on macOS 26.7.2; HTTP/1.1, HTTP/2 and HTTP/3); its navigation order is iOS's.
SAFARI_MACOS_BODY_HEADER_ORDER: Final[tuple[str, ...]] = (
    "accept", "content-type", "origin", "sec-fetch-site", "sec-fetch-mode", "user-agent", "referer",
    "sec-fetch-dest", "content-length", "accept-language", "priority", "accept-encoding", "cookie", "connection")


# Where Chromium puts the headers a request adds between its default headers (the
# rest keep their order). Measured on form POSTs and navigations with a Referer and
# cookies: Chrome 69-113 on Android emulators, Chrome for Testing 120-152 and Chrome
# 158 on Windows (2026-12-10), over HTTP/1.1 and HTTP/2. Content-Length and the
# Cache-Control of a form POST follow Host and Connection; Referer goes before
# Accept-Encoding; Cookie goes last (then HTTP/2's priority). Origin and Content-Type
# moved twice: before Chrome 83 Origin went before Upgrade-Insecure-Requests and
# Content-Type before User-Agent; Chrome 83-128 sent both before User-Agent; Chrome
# 129-147 before Upgrade-Insecure-Requests; Chrome 148 and later Content-Type before
# User-Agent and Origin after it.
CHROMIUM_SLOTTED: Final[tuple[str, ...]] = (
    "host", "connection", "content-length", "cache-control", "origin", "content-type", "referer", "cookie")


def chromium_major(identifier: str) -> int | None:
    """The Chromium major version of a Chromium-family profile (Chrome, Brave, Edge,
    Opera), None for other profiles and for Chrome on iOS (WebKit)."""
    if identifier.startswith("chrome_ios_"):
        return None
    if identifier.startswith(("chrome_", "brave_")):
        return int(_major(identifier, identifier.split("_")[0]))
    if identifier.startswith("edge_"):
        return 131 if identifier == "edge_latest" else int(_major(identifier, "edge"))
    if identifier.startswith("opera_"):
        major = _major(identifier, "opera")
        return int(_OPERA_BUILDS.get(major, (_opera_chromium(major),))[0].split(".")[0])
    return None


def chromium_header_order(major: int, names: list[str]) -> list[str]:
    """The wire order of a Chromium request with the headers ``names`` (in the order
    they were set): see CHROMIUM_SLOTTED."""
    out = [n.lower() for n in names if n.lower() not in CHROMIUM_SLOTTED]

    def put(new: list[str], anchor: str, after: bool = False, fallback: str | None = None) -> None:
        for a in (anchor, fallback):
            if a in out:
                i = out.index(a) + (1 if after else 0)
                out[i:i] = new
                return
        out.extend(new)

    if major < 83:
        put(["origin"], "upgrade-insecure-requests", fallback="user-agent")
        put(["content-type"], "user-agent")
    elif major < 129:
        put(["origin", "content-type"], "user-agent")
    elif major < 148:
        put(["origin", "content-type"], "upgrade-insecure-requests", fallback="user-agent")
    else:
        put(["content-type"], "user-agent")
        put(["origin"], "user-agent", after=True)
    put(["referer"], "accept-encoding")
    return ["host", "connection", "content-length", "cache-control", *out, "cookie"]


def header_slots(identifier: str, method: str = "GET", os_name: str | None = None,
                 names: list[str] | None = None, dest: str | None = None) -> tuple[str, ...] | None:
    """The browser's own header order of a profile (its default headers and the ones
    pages and the network stack add), None where the order the headers were set is kept.
    Safari orders a request with a method other than GET and HEAD like its fetch() POST.
    A chrome_* profile with os_name="ios" is Chrome on iOS: WebKit, so Safari's order.
    Chromium profiles place the headers a request adds (names: those of the request),
    see CHROMIUM_SLOTTED.
    Safari 16 and 17 (safari_ios_16_7, safari_ios_17_0, and safari_ios_16_0 by inference)
    order by the set of headers: names (those of the request) picks the order, see
    SAFARI_16_HEADER_ORDERS."""
    if identifier.startswith(("firefox_", "tor_")):
        return FIREFOX_HEADER_ORDER
    if identifier in _SAFARI_16:
        have = [n.lower() for n in (names if names is not None else _safari_headers(identifier, os_name or "ios"))]
        if method.upper() not in ("GET", "HEAD"):
            have.append("content-length")
        return pick_header_order(SAFARI_16_HEADER_ORDERS, have)
    if identifier == "cfnetwork_ios_16_7":
        return CFNETWORK_16_HEADER_ORDER
    if identifier in SAFARI_FETCH_METADATA or (os_name == "ios" and identifier.startswith("chrome_")):
        macos = identifier.startswith("safari_") and validate_os(os_name, identifier) == "macos"
        if method.upper() in ("GET", "HEAD"):
            # a reload: a page (dest: its Sec-Fetch-Dest) with Cache-Control; only page
            # reloads (max-age=0) were recorded
            if names is not None and "cache-control" in (n.lower() for n in names) \
                    and (dest is None or dest.strip().lower() == "document"):
                site_first = macos or identifier in _SAFARI_RELOAD_SITE_FIRST
                return SAFARI_MACOS_RELOAD_HEADER_ORDER if site_first else SAFARI_RELOAD_HEADER_ORDER
            return SAFARI_HEADER_ORDER
        return SAFARI_MACOS_BODY_HEADER_ORDER if macos else SAFARI_BODY_HEADER_ORDER
    if identifier.startswith("cfnetwork_"):
        return CFNETWORK_HEADER_ORDER
    major = chromium_major(identifier)
    if major is not None and names is not None:
        return tuple(chromium_header_order(major, names))
    return None


def h1_header_slots(identifier: str, method: str = "GET", os_name: str | None = None,
                    names: list[str] | None = None) -> tuple[str, ...] | None:
    """The header order over HTTP/1.1 (with "host" and "connection") of a profile whose
    order there is not its header_slots() one with Host first: Safari 16 and 17, see
    SAFARI_16_H1_HEADER_ORDERS. None for the other profiles."""
    if identifier not in _SAFARI_16:
        return None
    have = [n.lower() for n in (names if names is not None else _safari_headers(identifier, os_name or "ios"))]
    have += ["host", "connection"] + ([] if method.upper() in ("GET", "HEAD") else ["content-length"])
    return pick_header_order(SAFARI_16_H1_HEADER_ORDERS, have)


# The "priority" header (RFC 9218) a request carries over HTTP/2 when its headers have
# none (HTTP/3 adds it from the profile's captured fingerprint): Safari 18+ (whose
# default headers have it, for HTTP/1.1 too) and URLSession on iOS 26+.
APPLE_H2_PRIORITY: Final[dict[str, str]] = {
    **{name: "u=0, i" for name in SAFARI_FETCH_METADATA}, "cfnetwork_ios_26_7": "u=3", "cfnetwork_ios_27_2": "u=3"}


def default_headers(identifier: str, os_name: str | None = None, header_style: str | None = None) -> Headers:
    """Browser-plausible baseline headers for a profile; any key can be overridden.

    Always a Headers mapping (every operation ignores case and keeps the spelling).
    Browser and Apple profiles (Safari, Chrome on iOS, URLSession) spell the names as
    the client does over HTTP/1.1 (Canonical-Case; HTTP/2 and HTTP/3 lowercase them);
    other app profiles use lowercase names.
    header_style="okhttp" (the default for okhttp profiles) starts empty: okhttp
    has no application-level default headers, its bridge adds Accept-Encoding and
    User-Agent at the network layer, in their own slots. So does
    header_style="urlconnection" (HttpURLConnection profiles)."""
    if resolve_header_style(identifier, header_style) in ("okhttp", "urlconnection"):
        return Headers()
    headers = _default_headers(identifier, os_name)
    if identifier.startswith(_BROWSER_PREFIXES + _APPLE_PREFIXES):
        return Headers((_wire_name(k), v) for k, v in headers.items())
    return Headers(headers)  # apps: names as the library writes them


def _default_headers(identifier: str, os_name: str | None) -> dict[str, str]:
    os_name = validate_os(os_name, identifier)
    if identifier.startswith("chrome_ios_"):
        return _safari_headers(identifier, os_name)
    if identifier.startswith("cfnetwork_"):
        return _cfnetwork_headers(identifier)
    if identifier.startswith("chrome_") or identifier == "cloudscraper":
        return _chrome_headers(identifier if identifier != "cloudscraper" else "chrome_131", os_name)
    if identifier.startswith("brave_"):
        return _brave_headers(identifier, os_name)
    if identifier.startswith("opera_"):
        return _opera_headers(identifier, os_name)
    if identifier.startswith("firefox_"):
        return _firefox_headers(identifier, os_name)
    if identifier.startswith("safari_macos"):
        return _safari_headers(identifier, os_name)
    if identifier.startswith(("safari_", "mms_")):
        return _safari_headers(identifier, os_name)
    if identifier.startswith("edge_"):
        return _edge_headers(identifier, os_name)
    if identifier.startswith("tor_"):
        return _tor_headers(identifier, os_name)
    if identifier.startswith(("okhttp4", "conscrypt_android", "okhttp4_conscrypt")):
        return _okhttp_headers(identifier)
    if identifier in URLCONNECTION_IDENTIFIERS:  # header_style="raw": what the layer would add
        return {"User-Agent": dalvik_user_agent(identifier), "Connection": "Keep-Alive", "Accept-Encoding": "gzip"}
    return _app_headers(identifier, os_name)


def guess_os_from_url(url: str) -> str:
    """Heuristic helper used by docs/tests: http(s) URL -> host token (unused by core)."""
    return urlsplit(url).hostname or ""
