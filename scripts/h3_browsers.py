"""Download real browser builds and record their HTTP/3 fingerprint with h3_capture.

  python scripts/h3_browsers.py chrome 103 104 ... [--cache DIR] [--out DIR]
  python scripts/h3_browsers.py firefox 102.0 120.0 ... [--cache DIR] [--out DIR]
  python scripts/h3_browsers.py opera 89.0.4447.38 ...
  python scripts/h3_browsers.py brave 1.101.67 ...
  python scripts/h3_browsers.py edge installed

Brave comes from its GitHub releases (the portable zip), Opera from its archive. Edge
has no portable build: "installed" (or the installed version) is the Edge of this
machine, which a Windows runner of GitHub Actions has too.

Chrome 113+ comes from Chrome for Testing, older milestones from Chromium snapshots at the
milestone's branch position (unbranded Chromium, same network stack). Windows x64 only.
Every capture records the exact build it came from.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

CFT = "https://googlechromelabs.github.io/chrome-for-testing/known-good-versions-with-downloads.json"
DASH = "https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Windows&num=1&milestone={}"
SNAP = "https://www.googleapis.com/storage/v1/b/chromium-browser-snapshots/o?prefix=Win_x64/{}&delimiter=/"
SNAP_FILE = "https://storage.googleapis.com/chromium-browser-snapshots/Win_x64/{}/chrome-win.zip"
FIREFOX = "https://archive.mozilla.org/pub/firefox/releases/{0}/win64/en-US/Firefox%20Setup%20{0}.exe"
OPERA = "https://get.geo.opera.com/pub/opera/desktop/{0}/win/Opera_{0}_Setup_x64.exe"
BRAVE = "https://github.com/brave/brave-browser/releases/download/v{0}/brave-v{0}-win32-x64.zip"
SEVENZIP = r"C:\Program Files\7-Zip\7z.exe"


def _json(url: str):
    with urllib.request.urlopen(url, timeout=60) as r:
        return json.load(r)


def _download(url: str, dest: Path) -> Path:
    if dest.exists() and dest.stat().st_size:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    print(f"  download {url}", flush=True)
    with urllib.request.urlopen(url, timeout=600) as r, open(tmp, "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
    tmp.replace(dest)
    return dest


def _find(root: Path, name: str) -> Path:
    for p in root.rglob(name):
        return p
    raise FileNotFoundError(f"{name} not in {root}")


def chrome_build(milestone: int, cache: Path) -> tuple[Path, dict]:
    if milestone >= 113:
        versions = [v for v in _json(CFT)["versions"] if v["version"].split(".")[0] == str(milestone)
                    and any(d["platform"] == "win64" for d in v.get("downloads", {}).get("chrome", []))]
        v = versions[-1]
        url = next(d["url"] for d in v["downloads"]["chrome"] if d["platform"] == "win64")
        build = {"source": "chrome-for-testing", "version": v["version"], "url": url}
        target = cache / f"chrome-{v['version']}"
    else:
        rel = _json(DASH.format(milestone))[0]
        base = int(rel["chromium_main_branch_position"])
        pos = None
        for digits in (5, 4, 3):
            prefix = str(base)[:digits]
            listing = _json(SNAP.format(prefix))
            found = sorted(int(p.split("/")[1]) for p in listing.get("prefixes", []) if p.split("/")[1].isdigit())
            below = [p for p in found if p <= base]
            if below:
                pos = below[-1]
                break
        if pos is None:
            raise RuntimeError(f"no snapshot at or below {base}")
        url = SNAP_FILE.format(pos)
        build = {"source": "chromium-snapshot", "milestone_version": rel["version"],
                 "branch_position": base, "snapshot_position": pos, "url": url}
        target = cache / f"chromium-{milestone}-{pos}"
    if not target.exists():
        archive = _download(url, cache / "dl" / (target.name + ".zip"))
        with zipfile.ZipFile(archive) as z:
            z.extractall(target)
    return _find(target, "chrome.exe"), build


def firefox_build(version: str, cache: Path) -> tuple[Path, dict]:
    url = FIREFOX.format(version)
    target = cache / f"firefox-{version}"
    if not target.exists():
        archive = _download(url, cache / "dl" / f"firefox-{version}.exe")
        subprocess.run([SEVENZIP, "x", "-y", f"-o{target}", str(archive)], check=True, stdout=subprocess.DEVNULL)
    return _find(target, "firefox.exe"), {"source": "mozilla-archive", "version": version, "url": url}


def opera_build(version: str, cache: Path) -> tuple[Path, dict]:
    url = OPERA.format(version)
    target = cache / f"opera-{version}"
    if not target.exists():
        archive = _download(url, cache / "dl" / f"opera-{version}.exe")
        subprocess.run([SEVENZIP, "x", "-y", f"-o{target}", str(archive)], check=True, stdout=subprocess.DEVNULL)
    return _find(target, "opera.exe"), {"source": "opera-archive", "version": version, "url": url}


def brave_build(version: str, cache: Path) -> tuple[Path, dict]:
    url = BRAVE.format(version)
    target = cache / f"brave-{version}"
    if not target.exists():
        archive = _download(url, cache / "dl" / f"brave-v{version}.zip")
        with zipfile.ZipFile(archive) as z:
            z.extractall(target)
    exe = _find(target, "brave.exe")
    build = {"source": "brave-github", "version": version, "url": url}
    # the directory next to brave.exe is <Chromium major>.<Brave version>
    for d in exe.parent.iterdir():
        if m := re.fullmatch(r"(\d+)\." + re.escape(version), d.name):
            build["chromium_major"] = int(m.group(1))
    return exe, build


def installed_edge() -> tuple[Path, str] | None:
    """The newest msedge.exe of this machine and its version."""
    found = []
    base = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft"
    for exe in [base / "Edge" / "Application" / "msedge.exe", *base.glob("EdgeCore/*/msedge.exe")]:
        if not exe.is_file():
            continue
        versions = [d.name for d in exe.parent.iterdir() if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", d.name)] \
            if exe.parent.name == "Application" else [exe.parent.name]
        for v in versions:
            found.append((tuple(int(x) for x in v.split(".")), exe, v))
    if not found:
        return None
    _, exe, v = max(found)
    return exe, v


def edge_build(version: str, cache: Path) -> tuple[Path, dict]:
    edge = installed_edge()
    if edge is None:
        raise FileNotFoundError("no installed Edge (msedge.exe under Program Files (x86)\\Microsoft)")
    exe, installed = edge
    # Edge comes with Windows and updates itself; another build of the same major version
    # sends the same (Edge Stable from edgeupdates.microsoft.com, the runner's Edge)
    if version != "installed" and version.split(".")[0] != installed.split(".")[0]:
        raise FileNotFoundError(f"Edge {version} asked for, {installed} installed")
    return exe, {"source": "installed", "version": installed}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("browser", choices=["chrome", "firefox", "opera", "brave", "edge"])
    ap.add_argument("versions", nargs="+")
    ap.add_argument("--cache", default=os.environ.get("TAMAMO_BROWSER_CACHE", "browsers"))
    ap.add_argument("--out", default="h3_captures")
    ap.add_argument("--headless", default=None)
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--chrome-flag", action="append", default=[],
                    help="extra Chromium switch, e.g. --enable-features=PostQuantumKyber")
    ap.add_argument("--tag", default="", help="suffix of the capture file names, e.g. pq")
    args = ap.parse_args()
    import h3_capture  # needs aioquic; the download helpers above do not
    cache, out = Path(args.cache), Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for v in args.versions:
        try:
            if args.browser == "chrome":
                exe, build = chrome_build(int(v), cache)
                headless = args.headless or ("new" if int(v) >= 112 else "old")
            elif args.browser == "opera":
                exe, build = opera_build(v, cache)
                headless = args.headless or ("new" if int(v.split(".")[0]) >= 98 else "old")
            elif args.browser in ("brave", "edge"):
                exe, build = (brave_build if args.browser == "brave" else edge_build)(v, cache)
                v = build["version"]
                headless = args.headless or "new"
            else:
                exe, build = firefox_build(v, cache)
                headless = args.headless or "yes"
            for i in range(args.repeat):
                if args.browser == "firefox":
                    cap = h3_capture.capture_firefox(str(exe), headless != "none")
                else:
                    cap = h3_capture.capture_chrome(str(exe), headless, extra_args=args.chrome_flag)
                cap["build"] = build
                tag = f"_{args.tag}" if args.tag else ""
                name = f"{args.browser}_{v}{tag}" + (f"_{i}" if args.repeat > 1 else "") + ".json"
                (out / name).write_text(json.dumps(cap, indent=1, ensure_ascii=False), encoding="utf-8")
                fp = h3_capture.fingerprint(cap) if cap["connections"] else {}
                print(f"{name}: ok={cap['ok']} conns={len(cap['connections'])} ja4={fp.get('tls.ja4')} "
                      f"version={cap['client'].get('version')}", flush=True)
        except Exception as exc:  # noqa: BLE001 - keep going, report
            print(f"{args.browser} {v}: FAILED {exc!r}", flush=True)


if __name__ == "__main__":
    main()
