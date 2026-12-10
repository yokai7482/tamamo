"""Keep tamamo's newest Chrome and Firefox profiles current.

  python scripts/browser_update.py check [--github-output FILE]
  python scripts/browser_update.py update [--chrome MILESTONE] [--firefox VERSION]
         [--cache DIR] [--work DIR] [--report FILE] [--no-tests]

check compares the current stable releases (the Stable channel of Chrome for Testing,
LATEST_FIREFOX_VERSION of product-details.mozilla.org) with Profiles.LATEST_CHROME and
Profiles.LATEST_FIREFOX and prints what is new.

update adds chrome_<milestone> and chrome_<milestone>_PSK, or firefox_<major>, from
captures of the release build on this machine (Windows x64 with 7-Zip, see
h3_browsers.py; Chrome: the newest Chrome for Testing build of the milestone):

  1. the first TLS ClientHello, HTTP/2 navigation (3 runs) and HTTP/1.1 navigation
     (browser_hellos.py capture) -> native/<browser>_hellos.json
  2. QUIC and HTTP/3 (h3_browsers.py, 3 runs) -> native/h3profiles.json and
     profiles.HTTP3_FINGERPRINTS (h3_profiles.py --merge)
  3. the navigation headers -> tests/fixtures/browser_headers.json
  4. tamamo/profiles.py: ALL_IDENTIFIERS, Profiles.LATEST_*, Profiles.<NAME>
  5. the native library (scripts/build-native.*), then the fixtures of the new
     identifiers in tests/fixtures/profiles.json (profile_fixtures.py --only)
  6. the docs (profile counts, the default, the profile tables), CHANGELOG [Unreleased]
  7. the tests that compare profiles with captures

A release keeps the HTTP/2 layer of the base profile (upstream's newest of the family).
If the capture's SETTINGS, WINDOW_UPDATE, pseudo-header order or HEADERS priority
differ from it, update stops before changing anything: the release needs a Go profile.
Default headers are code (tamamo/profiles.py); a release that changes them fails the
header tests, and the report shows the difference.

The report (--report, Markdown) is the body of the pull request the freshness workflow
opens. Needs cryptography, hpack, and aioquic (the capture scripts).
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
NATIVE = ROOT / "native"
sys.path[:0] = [str(SCRIPTS), str(ROOT), str(ROOT / "tests")]

CFT_LATEST = "https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions.json"
FIREFOX_VERSIONS = "https://product-details.mozilla.org/1.0/firefox_versions.json"
UPSTREAM_PROFILES = 83  # tls-client v1.16.0 (docs/profiles.md "Profile sources")
# the base of a family's first captured release: upstream's newest profile
FIRST_BASE = {"chrome": "chrome_152", "firefox": "firefox_148"}
BEGIN, END = "    # --- captured releases begin ---", "    # --- captured releases end ---\n"


def _json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "tamamo-browser-update"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def _run(*args: str, **kw) -> None:
    print("+", " ".join(args), flush=True)
    subprocess.run(list(args), check=True, cwd=ROOT, **kw)


def _major(identifier: str) -> int:
    return int(identifier.split("_")[1])


def _key(name: str) -> tuple:
    """Sort key of a profile name: family, version, PSK after the plain profile."""
    family, version = name.split("_")[:2]
    return family, int(version), name.endswith("_PSK")


def _profiles_py() -> str:
    return (ROOT / "tamamo" / "profiles.py").read_text(encoding="utf-8")


def latest_in_tamamo() -> dict[str, int]:
    text = _profiles_py()
    return {b: int(re.search(rf'LATEST_{b.upper()} = "{b}_(\d+)"', text).group(1)) for b in ("chrome", "firefox")}


# ---------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------

def check() -> dict:
    chrome = _json(CFT_LATEST)["channels"]["Stable"]["version"]
    firefox = _json(FIREFOX_VERSIONS)["LATEST_FIREFOX_VERSION"]
    have = latest_in_tamamo()
    out = {"chrome": {"release": chrome, "version": chrome.split(".")[0], "tamamo": have["chrome"]},
           "firefox": {"release": firefox, "version": firefox, "tamamo": have["firefox"]}}
    for browser, info in out.items():
        info["new"] = int(info["release"].split(".")[0]) > info["tamamo"]
    return out


# ---------------------------------------------------------------------------
# update
# ---------------------------------------------------------------------------

class Report:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.problems: list[str] = []

    def add(self, line: str) -> None:
        print(line, flush=True)
        self.lines.append(line)

    def problem(self, line: str) -> None:
        print("PROBLEM:", line, flush=True)
        self.problems.append(line)


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _dump(path: Path, data, sort_keys: bool = True) -> None:
    path.write_text(json.dumps(data, indent=1, sort_keys=sort_keys, ensure_ascii=False) + "\n",
                    encoding="utf-8", newline="\n")


def capture_tcp(browser: str, version: str, work: Path, cache: str) -> None:
    common = [sys.executable, str(SCRIPTS / "browser_hellos.py"), "capture", "--browser", browser, version,
              "--cache", cache, "--out", str(work / "tcp")]
    _run(*common, "--repeat", "3")
    _run(*common, "--repeat", "1", "--alpn", "http/1.1")


def capture_h3(browser: str, version: str, work: Path, cache: str) -> None:
    _run(sys.executable, str(SCRIPTS / "h3_browsers.py"), browser, version, "--cache", cache,
         "--out", str(work / "h3"), "--repeat", "3")


def _version_key(version: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", version))


def _captures(browser: str, version: str, work: Path) -> list[dict]:
    """The TCP captures of the release in --work: a Chrome milestone may have captures
    of several Chrome for Testing builds, and only the newest build counts."""
    caps = []
    for f in sorted((work / "tcp").glob(f"{browser}_*.json")):
        cap = _load(f)
        build = cap.get("build", {}).get("version", "")
        if (build.split(".")[0] == version) if browser == "chrome" else (build == version):
            caps.append(cap)
    if not caps:
        return []
    newest = max((c["build"]["version"] for c in caps), key=_version_key)
    return [c for c in caps if c["build"]["version"] == newest]


def _navigation(caps: list[dict]) -> list | None:
    """The headers of the first navigation (GET /)."""
    for cap in caps:
        for req in cap.get("requests", []):
            headers = req.get("headers") or []
            if req.get("alpn") == "h2" and [v for k, v in headers if k == ":path"] == ["/"]:
                return headers
            if req.get("request_line", "").startswith("GET / "):
                return headers
    return None


class ReleaseError(Exception):
    """The release cannot be added by this script."""


def prepare_release(browser: str, version: str, work: Path, cache: str) -> dict:
    """Capture (unless --work has the captures) and check one release; changes nothing."""
    import browser_hellos  # noqa: E402
    import tamamo  # noqa: E402

    caps = _captures(browser, version, work)
    if not caps:
        capture_tcp(browser, version, work, cache)
        caps = _captures(browser, version, work)
    h2caps = [c for c in caps if c.get("alpn") == "h2" and c.get("ok")]
    h1caps = [c for c in caps if c.get("alpn") == "http/1.1" and c.get("ok")]
    if not h2caps or not h1caps:
        raise ReleaseError(f"{browser} {version}: no usable capture in `{work / 'tcp'}`")
    full = h2caps[0]["build"]["version"]
    major = int(full.split(".")[0])
    name = f"{browser}_{major}"
    entry = browser_hellos.build_capture(h2caps, full, browser)
    hellos = _load(NATIVE / f"{browser}_hellos.json")
    held = hellos["profiles"].get(name, {}).get("capture")
    if held and hellos["captures"][held].get("build", {}).get("source") == "android-emulator":
        raise ReleaseError(f"`{name}` is a capture of Chrome on an Android emulator; it is not replaced by a desktop build")
    # the HTTP/2 layer must be the base profile's: the newest earlier captured release's base
    # (desktop releases: not the captures of Chrome on Android emulators)
    captured = {n: p for n, p in hellos["profiles"].items()
                if p.get("base") and not n.endswith("_PSK") and _major(n) <= major
                and hellos["captures"][p["capture"]].get("build", {}).get("source") != "android-emulator"}
    previous = max(captured, key=_key) if captured else None
    base = captured[previous]["base"] if previous else FIRST_BASE[browser]
    reference = hellos["captures"][captured[previous]["capture"]] if previous else None
    want_akamai = tamamo.describe(base)["akamai_fingerprint"]
    if entry.get("akamai") != want_akamai:
        raise ReleaseError(f"`{name}`: HTTP/2 `{entry.get('akamai')}` is not `{base}`'s `{want_akamai}`: "
                           "the release needs a Go profile (`extraProfiles` in `native/main.go`)")
    if reference and entry.get("header_priority") != reference.get("header_priority"):
        raise ReleaseError(f"`{name}`: HEADERS priority `{entry.get('header_priority')}` is not "
                           f"`{reference.get('header_priority')}` (`{previous}`): the release needs a Go profile")
    h2, h1 = _navigation(h2caps), _navigation(h1caps)
    if h2 is None or h1 is None:
        raise ReleaseError(f"`{name}`: no navigation request in the captures")
    names = [name] + ([f"{name}_PSK"] if browser == "chrome" else [])
    return {"browser": browser, "version": version, "full": full, "major": major, "names": names,
            "was": hellos["profiles"].get(name, {}).get("capture"),
            "entry": entry, "base": base, "previous": previous, "reference": reference, "h2": h2, "h1": h1}


def write_release(rel: dict, report: Report) -> None:
    """Steps 1 and 3: native/<browser>_hellos.json and tests/fixtures/browser_headers.json."""
    browser, full, base, names = rel["browser"], rel["full"], rel["base"], rel["names"]
    if rel["reference"]:
        ja4, old = rel["entry"]["ja4"], rel["reference"]["ja4"]
        report.add(f"- TLS: JA4 `{ja4}`" + (f", as `{rel['previous']}`" if ja4 == old
                                             else f" (was `{old}` in `{rel['previous']}`)"))
    hellos_path = NATIVE / f"{browser}_hellos.json"
    hellos = _load(hellos_path)
    hellos["captures"][full] = rel["entry"]
    hellos["profiles"][names[0]] = {"base": base, "capture": full}
    if browser == "chrome":
        hellos["profiles"][names[1]] = {"base": f"{base}_PSK", "capture": full, "psk": True}
    # a recaptured release leaves its old build behind
    used = {p["capture"] for p in hellos["profiles"].values()}
    hellos["captures"] = {v: c for v, c in sorted(hellos["captures"].items()) if v in used}
    _dump(hellos_path, hellos)
    report.add(f"- `{hellos_path.relative_to(ROOT).as_posix()}`: capture {full}, profiles "
               + ", ".join(f"`{n}`" for n in names) + f" (HTTP/2 of `{base}`, which the capture matches)")

    fixture_path = ROOT / "tests" / "fixtures" / "browser_headers.json"
    fixture = _load(fixture_path)
    key = f"chrome_{rel['major']}" if browser == "chrome" else f"firefox_{full}"
    for section in ("http2", "http1"):  # a recaptured Firefox release replaces its old version
        for old in [k for k in fixture[section] if k != key and browser == "firefox"
                    and re.fullmatch(rf"firefox_{rel['major']}\.[\d.]+", k)]:
            del fixture[section][old]
    fixture["http2"][key] = [[k, v] for k, v in rel["h2"] if not k.startswith(":")]
    fixture["http1"][key] = [[k, v] for k, v in rel["h1"]]
    if key not in fixture["how"]:
        fixture["how"] += f"; {key}: scripts/browser_update.py, {datetime.date.today().isoformat()}"
    _dump(fixture_path, fixture, sort_keys=False)
    report.add(f"- `tests/fixtures/browser_headers.json`: navigation headers of {key} (HTTP/2 and HTTP/1.1)")


def update_profiles_py(new: list[str], report: Report) -> None:
    """ALL_IDENTIFIERS, the constants, and LATEST_* when the release is newer."""
    path = ROOT / "tamamo" / "profiles.py"
    text = path.read_text(encoding="utf-8")
    head, rest = text.split(BEGIN, 1)
    comment, rest = rest.split("\n", 1)
    block, tail = rest.split(END, 1)
    lines = block.splitlines(keepends=True)
    comments = [ln for ln in lines if ln.strip().startswith("#")]
    names = re.findall(r'"([^"]+)"', "".join(ln for ln in lines if not ln.strip().startswith("#")))
    names = sorted(set(names) | set(new), key=_key)
    body = ""
    for family in ("chrome", "firefox"):
        members = [n for n in names if n.startswith(family + "_")]
        if members:
            body += "    " + " ".join(f'"{n}",' for n in members) + "\n"
    text = head + BEGIN + comment + "\n" + "".join(comments) + body + END + tail
    moved = []
    for family in ("chrome", "firefox"):
        latest = f"LATEST_{family.upper()}"
        current = re.search(rf'    {latest} = "({family}_\d+)"\n', text)
        for name in [n for n in new if n.startswith(family + "_") and not n.endswith("_PSK")]:
            if f'    {name.upper()} = "{name}"\n' not in text:
                text = text.replace(current.group(0), current.group(0) + f'    {name.upper()} = "{name}"\n')
            if _major(name) > _major(current.group(1)):
                text = text.replace(current.group(0), f'    {latest} = "{name}"\n')
                current = re.search(rf'    {latest} = "({family}_\d+)"\n', text)
                moved.append(f'`Profiles.{latest}` = `"{name}"`')
    path.write_text(text, encoding="utf-8", newline="\n")
    report.add("- `tamamo/profiles.py`: " + ", ".join(f"`{n}`" for n in new) + " in `ALL_IDENTIFIERS`"
               + ("; " + ", ".join(moved) if moved else ""))


def _identifiers() -> tuple[list[str], list[str]]:
    """ALL_IDENTIFIERS and HTTP3_FINGERPRINTS as tamamo/profiles.py has them now."""
    out = subprocess.run([sys.executable, "-c", "import json, tamamo.profiles as p; "
                          "print(json.dumps([list(p.ALL_IDENTIFIERS), sorted(p.HTTP3_FINGERPRINTS)]))"],
                         cwd=ROOT, capture_output=True, text=True, check=True)
    return tuple(json.loads(out.stdout))  # type: ignore[return-value]


def doc_rules(before: dict, after: dict) -> list[tuple[str, str, object]]:
    """(rule, regex, replacement) for every documentation text that names a count or the
    newest profile. Each rule must match somewhere when its value changes."""
    rules: list[tuple[str, str, object]] = []

    def literal(rule: str, template: str, old, new) -> None:
        if old != new:
            rules.append((rule, re.escape(template.format(old)), template.format(new).replace("\\", "\\\\")))

    t0, t1, h0, h1 = before["total"], after["total"], before["h3"], after["h3"]
    for template in ("{} browser and app profiles", "print(len(ALL_IDENTIFIERS))   # {}\n", "\n# {}\n",
                     "tamamo ships {} profiles", "All {} identifiers"):
        literal("profile count", template, t0, t1)
    for template in ("HTTP/3 over QUIC for {} profiles", "For {} profiles", "Only the {} profiles in",
                     "HTTP/3 and QUIC, for {} profiles", "The {} identifiers with a captured",
                     "available for {} profiles"):
        literal("HTTP/3 count", template, h0, h1)
    old, new = before["latest"]["chrome"], after["latest"]["chrome"]
    if old != new:
        rules += [
            ("default in the profile tables", rf"`{old}` \(default\), `chrome_\d+`", f"`{new}` (default), `{old}`"),
            ("Chromium range", rf"(Chromium \d+)-{_major(old)}\b", rf"\g<1>-{_major(new)}"),
            # the custom-fingerprint defaults (docs/custom-tls.md, docs/protocols.md)
            ("custom fingerprint defaults", rf"(of|from|\() ?`{old}`(\)|:|;| on| with| \(|$)",
             lambda m, old=old, new=new: m.group(0).replace(f"`{old}`", f"`{new}`")),
        ]
        for template in ('which is `"{}"`', '| `client_identifier` | `str` | `"{}"` |',
                         '`Profiles.LATEST_CHROME` is `"{}"`', "the latest Chrome, `{}`"):
            literal("default profile", template, old, new)
    old, new = before["latest"]["firefox"], after["latest"]["firefox"]
    if old != new:
        rules += [
            ("Firefox in the profile tables", rf"\| Firefox \| `{old}`, `firefox_\d+`", f"| Firefox | `{new}`, `{old}`"),
            ("Firefox range", rf"(Firefox \d+)-{_major(old)}\b", rf"\g<1>-{_major(new)}"),
        ]
        literal("newest Firefox", '`Profiles.LATEST_FIREFOX` is `"{}"`', old, new)
    return rules


def update_docs(before: dict, after: dict, report: Report) -> None:
    """Counts, the default and newest profiles, the profile tables of docs/profiles.md."""
    rules = doc_rules(before, after)
    hits = {r[1]: 0 for r in rules}
    extras = after["identifiers"][after["identifiers"].index("edge_99"):]
    for path in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]:
        rel = path.relative_to(ROOT).as_posix()
        text = original = path.read_text(encoding="utf-8")
        for _, pattern, repl in rules:
            text, count = re.subn(pattern, repl, text, flags=re.M)
            hits[pattern] += count
        if rel == "docs/profiles.md":
            # the "Profile list" table: every identifier of the family by version, in
            # ALL_IDENTIFIERS order within one (the "Choose a profile" table above it names
            # only the newest two); Chrome on iOS and on Android have rows of their own
            cut = text.index("\n## Profile list")
            table = text[cut:]
            for family, label in (("chrome", "Chrome"), ("firefox", "Firefox")):
                members = sorted((n for n in after["identifiers"] if n.startswith(family + "_")
                                  and not n.startswith("chrome_ios_") and not n.endswith("_android")),
                                 key=lambda n: int(n.split("_")[1]))
                table = _sub(table, rf"(\n\| {label} \| )`{family}_[^|]*?`( \| `windows` \|)",
                             lambda m, members=members: m.group(1) + ", ".join(f"`{n}`" for n in members) + m.group(2),
                             rel, report)
            listed = ", ".join(f"`{n}`" for n in extras[:-1]) + f", and `{extras[-1]}`"
            table = _sub(table, r"tamamo adds \d+: (?:`[^`]+`,? (?:and )?)*`[^`]+`\.",
                         lambda m: f"tamamo adds {len(extras)}: {listed}.", rel, report)
            text = text[:cut] + table
        if text != original:
            path.write_text(text, encoding="utf-8", newline="\n")
            report.add(f"- `{rel}`: updated")
    for rule, pattern, _ in rules:
        if not hits[pattern]:
            report.problem(f"documentation: no text for the {rule} (`{pattern}`); update it by hand")


def _sub(text: str, pattern: str, repl, path: str, report: Report) -> str:
    new, count = re.subn(pattern, repl, text)
    if count == 0:
        report.problem(f"`{path}`: no match for `{pattern}`; edit by hand")
    return new


def update_test_api(after: dict, report: Report) -> None:
    path = ROOT / "tests" / "test_api.py"
    text = path.read_text(encoding="utf-8")
    extras = after["total"] - UPSTREAM_PROFILES
    text = _sub(text, r"# \d+ upstream v1\.16\.0 profiles \+ \d+ extras",
                f"# {UPSTREAM_PROFILES} upstream v1.16.0 profiles + {extras} extras", "tests/test_api.py", report)
    text = _sub(text, r"assert len\(ALL_IDENTIFIERS\) == \d+", f"assert len(ALL_IDENTIFIERS) == {after['total']}",
                "tests/test_api.py", report)
    path.write_text(text, encoding="utf-8", newline="\n")


def update_changelog(releases: list[dict], before: dict, after: dict) -> None:
    path = ROOT / "CHANGELOG.md"
    text = path.read_text(encoding="utf-8")
    added, changed, replaced = [], [], []
    for rel in releases:
        label = rel["browser"].capitalize()
        what = " and ".join(f"`{n}`" for n in rel["names"])
        bullet = (f"- {what} profile{'s' if len(rel['names']) > 1 else ''}, captured from {label} "
                  f"{rel['full']}: the TLS ClientHello, HTTP/2, HTTP/3 and QUIC, and the default headers "
                  "are checked against the capture.")
        if rel["names"][0] not in before["identifiers"]:
            added.append(bullet)
        elif rel["was"] != rel["full"]:
            # added in this [Unreleased]: the bullet names the new build; released: a Changed bullet
            replaced.append((f"- {what} profile", bullet))
            changed.append(f"- {what} {'are' if len(rel['names']) > 1 else 'is'} captured again, "
                           f"from {label} {rel['full']} (was {rel['was']}).")
    for family in ("chrome", "firefox"):
        if after["latest"][family] != before["latest"][family]:
            extra = " (the default profile)" if family == "chrome" else ""
            changed.append(f"- `Profiles.LATEST_{family.upper()}`{extra} is `\"{after['latest'][family]}\"`.")
    if "## [Unreleased]" not in text:
        first = text.index("\n## [")
        text = text[:first] + "\n## [Unreleased]\n" + text[first:]
    start = text.index("## [Unreleased]")
    end = text.find("\n## [", start + 1)
    end = len(text) if end < 0 else end
    section = text[start:end]
    for prefix, bullet in replaced:
        if f"\n{prefix}" in section:
            section = re.sub(rf"\n{re.escape(prefix)}[^\n]*", lambda m, b=bullet: "\n" + b, section)
            changed = [c for c in changed if not c.startswith(prefix.replace(" profile", " "))]
    # a later release replaces the LATEST_* bullet of an earlier one; a second run adds nothing
    for family in ("chrome", "firefox"):
        if any(f"`Profiles.LATEST_{family.upper()}`" in c for c in changed):
            section = re.sub(rf"\n- `Profiles\.LATEST_{family.upper()}`[^\n]*", "", section)
    for heading, bullets in (("### Added", added), ("### Changed", changed)):
        bullets = [b for b in bullets if b not in section]
        if not bullets:
            continue
        if heading in section:
            pos = section.index(heading) + len(heading) + 1
            section = section[:pos] + "\n".join(bullets) + "\n" + section[pos:]
        else:
            section = section.rstrip("\n") + f"\n\n{heading}\n" + "\n".join(bullets) + "\n"
    text = text[:start] + section.rstrip("\n") + "\n" + text[end:]
    path.write_text(text, encoding="utf-8", newline="\n")


def build_native() -> None:
    if os.name == "nt":
        _run("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS / "build-native.ps1"))
    else:
        _run("sh", str(SCRIPTS / "build-native.sh"))


def state() -> dict:
    identifiers, h3 = _identifiers()
    latest = latest_in_tamamo()
    return {"identifiers": identifiers, "total": len(identifiers), "h3": len(h3),
            "latest": {b: f"{b}_{v}" for b, v in latest.items()}}


def write_report(path: str | None, report: Report) -> None:
    if not path:
        return
    body = ["Captured on " + datetime.date.today().isoformat() + " by `scripts/browser_update.py`.", ""]
    body += report.lines
    if report.problems:
        body += ["", "## Needs a look", ""] + [f"- {p}" for p in report.problems]
    Path(path).write_text("\n".join(body) + "\n", encoding="utf-8")


def update(args) -> int:
    """0: added and tested; 1: added, tests fail; 2: added, a step needs a hand edit;
    3: nothing added (the report says why)."""
    report = Report()
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    before = state()
    # capture and check every release before anything is written: one that needs a Go
    # profile does not hold up the other
    releases = []
    for browser, version in (("chrome", args.chrome), ("firefox", args.firefox)):
        if version:
            try:
                releases.append(prepare_release(browser, version, work, args.cache))
            except ReleaseError as e:
                report.problem(str(e))
    if not releases:
        write_report(args.report, report)
        print("nothing added")
        return 3
    new = [n for rel in releases for n in rel["names"]]
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as f:
            f.write("added=" + " and ".join(rel["names"][0] for rel in releases) + "\n")
    for rel in releases:
        report.add(f"### {rel['browser'].capitalize()} {rel['full']}")
        write_release(rel, report)
    report.add("### Repository")
    update_profiles_py(new, report)
    # HTTP/3: needs the identifiers in tamamo/profiles.py and the hellos files
    for rel in releases:
        if not list((work / "h3").glob(f"{rel['browser']}_{rel['version']}*.json")):
            capture_h3(rel["browser"], rel["version"], work, args.cache)
    if (work / "h3").exists():
        _run(sys.executable, str(SCRIPTS / "h3_profiles.py"), str(work / "h3"), "--merge")
    after = state()
    missing_h3 = [n for n in new if n not in _identifiers()[1]]
    if missing_h3:
        report.problem("no HTTP/3 capture for " + ", ".join(f"`{n}`" for n in missing_h3))
    else:
        report.add("- `native/h3profiles.json`: HTTP/3 and QUIC captured from the same builds")
    update_test_api(after, report)
    update_docs(before, after, report)
    update_changelog(releases, before, after)
    report.add("- `CHANGELOG.md`: [Unreleased]")
    if not args.no_build:
        build_native()
        _run(sys.executable, str(SCRIPTS / "profile_fixtures.py"), "--update", "--only", *new)
        report.add("- `tests/fixtures/profiles.json`: entries of the new identifiers")
    status = 0
    if not args.no_tests and not args.no_build:
        tests = ["tests/test_api.py", "tests/test_browser_headers.py", "tests/test_firefox_hellos.py",
                 "tests/test_chrome_hellos.py", "tests/test_profile_fixtures.py", "tests/test_h3_fingerprints.py"]
        result = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *tests],
                                cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
        tail = "\n".join(result.stdout.strip().splitlines()[-40:])
        print(result.stdout[-20000:], result.stderr[-5000:])
        if result.returncode:
            status = 1
            report.problem("tests that compare the profiles with the captures fail:\n\n```\n" + tail + "\n```")
        else:
            report.add(f"- tests: `{tail.splitlines()[-1] if tail else 'passed'}`")
    write_report(args.report, report)
    return status or (2 if report.problems else 0)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check")
    c.add_argument("--github-output", help="append chrome=<milestone|> and firefox=<version|> to this file")
    u = sub.add_parser("update")
    u.add_argument("--chrome", help="Chrome milestone, e.g. 160")
    u.add_argument("--firefox", help="Firefox version, e.g. 162.0")
    u.add_argument("--cache", default=os.environ.get("TAMAMO_BROWSER_CACHE", "browsers"))
    u.add_argument("--work", default="browser_update", help="captures go here; those already here are used again")
    u.add_argument("--report", help="write the Markdown summary here")
    u.add_argument("--no-build", action="store_true", help="do not build the native library or the fixtures")
    u.add_argument("--no-tests", action="store_true")
    u.add_argument("--github-output", help="append added=<the new profiles> to this file")
    args = ap.parse_args()
    for stream in (sys.stdout, sys.stderr):  # pytest output and captured headers are UTF-8
        stream.reconfigure(encoding="utf-8", errors="replace")
    if args.command == "check":
        result = check()
        print(json.dumps(result, indent=1))
        if args.github_output:
            with open(args.github_output, "a", encoding="utf-8") as f:
                f.write(f"chrome={result['chrome']['version'] if result['chrome']['new'] else ''}\n")
                f.write(f"firefox={result['firefox']['version'] if result['firefox']['new'] else ''}\n")
        return 0
    return update(args)


if __name__ == "__main__":
    raise SystemExit(main())
