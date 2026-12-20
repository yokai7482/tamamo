#!/usr/bin/env python3
"""Patched copies of upstream Go modules (native/third_party/<name>).

The copies are ordinary packages of the main module github.com/yokai7482/tamamo: their
imports of each other use the local path (github.com/bogdanfinn/fhttp/http2 ->
github.com/yokai7482/tamamo/native/third_party/fhttp/http2), so that the engine can be
imported by other modules, where replace directives do not apply. Every copy is the
upstream module at the version in native/third_party/versions.json, without go.mod,
tests and examples, plus the changes in native/third_party/patches/<name>.patch (unified
diff, also the review record). The patches compare in upstream's import paths: the
copies are rewritten back (to_upstream) before the comparison.

    python scripts/third_party.py check   # copies == upstream + patch, nothing else (CI)
    python scripts/third_party.py diff    # rewrite patches from the edited copies
    python scripts/third_party.py sync    # fresh copies from upstream + git apply patches
                                          # (after bumping a version in versions.json)
"""
from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NATIVE = ROOT / "native"
THIRD = NATIVE / "third_party"
PATCHES = THIRD / "patches"
MODULES = {  # local name -> module path
    "fhttp": "github.com/bogdanfinn/fhttp",
    "tls-client": "github.com/bogdanfinn/tls-client",
    "utls": "github.com/bogdanfinn/utls",
    "quic-go-utls": "github.com/bogdanfinn/quic-go-utls",
    "qpack": "github.com/quic-go/qpack",
    # unpatched, but it imports fhttp and utls: on its upstream path it would pull in
    # upstream fhttp/utls, whose types differ from the copies'
    "websocket": "github.com/bogdanfinn/websocket",
}
VERSIONS = THIRD / "versions.json"  # module path -> upstream version
LOCAL = "github.com/yokai7482/tamamo/native/third_party/"
# h2i (a CLI, needs golang.org/x/term) and quic-go-utls/internal/mocks (go.uber.org/mock)
# are not used and would add requirements to the main module
SKIP_DIRS = {"h2i", "mocks", "testdata", "tests", "example", "examples", "_examples", ".github",
             "docs", "integrationtests", "interop", "fuzzing"}
KEEP_FILES = re.compile(r"(?i)^(license.*|copying.*|patents|notice.*)$")

_END = r"(?=[/\".\s`]|$)"  # the module path ends: package path, string, linkname symbol
_UPSTREAM = re.compile("(" + "|".join(re.escape(m) for m in sorted(MODULES.values(), key=len, reverse=True))
                       + ")" + _END, re.M)
_LOCAL = re.compile(re.escape(LOCAL) + "(" + "|".join(re.escape(n) for n in sorted(MODULES, key=len, reverse=True))
                    + ")" + _END, re.M)
_NAMES = {module: name for name, module in MODULES.items()}


def to_local(text: str) -> str:
    """Upstream module paths -> the paths of the copies in this module."""
    return _UPSTREAM.sub(lambda m: LOCAL + _NAMES[m.group(1)], text)


def to_upstream(text: str) -> str:
    """The inverse of to_local."""
    return _LOCAL.sub(lambda m: MODULES[m.group(1)], text)


def _version(module: str) -> str:
    versions = json.loads(VERSIONS.read_text(encoding="utf-8"))
    if module not in versions: sys.exit(f"{module} has no version in {VERSIONS.relative_to(ROOT).as_posix()}")
    return versions[module]


def _pristine(module: str, version: str) -> Path:
    out = subprocess.run(["go", "mod", "download", "-json", f"{module}@{version}"], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout
    return Path(json.loads(out)["Dir"])


def _files(base: Path) -> dict[str, Path]:
    found = {}
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            if name.endswith(".go") and not name.endswith("_test.go") or KEEP_FILES.match(name):
                path = Path(dirpath) / name
                found[path.relative_to(base).as_posix()] = path
    return found


def _stray(copy: Path) -> list[str]:
    """Files in a copy that the diff does not cover (a .syso, .s, .c or embedded file
    would be built or linked without showing up in the patch)."""
    covered = set(_files(copy))
    return sorted(p.relative_to(copy).as_posix() for p in copy.rglob("*")
                  if p.is_file() and p.relative_to(copy).as_posix() not in covered)


def _read(path: Path) -> list[str]:
    text = path.read_bytes().decode("utf-8").replace("\r\n", "\n")
    if path.resolve().is_relative_to(THIRD.resolve()):
        text = to_upstream(text)  # a copy, compared in upstream's import paths
    return text.splitlines(keepends=True)


def _diff(name: str, pristine: Path, copy: Path) -> str:
    upstream, local = _files(pristine), _files(copy)
    chunks = []
    for rel in sorted(set(upstream) | set(local)):
        a = _read(upstream[rel]) if rel in upstream else []
        b = _read(local[rel]) if rel in local else []
        if a == b and (rel in upstream) == (rel in local): continue  # an added empty file differs
        fromfile = f"a/{rel}" if rel in upstream else "/dev/null"
        tofile = f"b/{rel}" if rel in local else "/dev/null"
        lines = list(difflib.unified_diff(a, b, fromfile, tofile, n=3))
        mode = ("new file mode 100644\n" if rel not in upstream else
                "deleted file mode 100644\n" if rel not in local else "")
        chunks.append(f"diff --git a/{rel} b/{rel}\n{mode}" + "".join(
            line if line.endswith("\n") else line + "\n\\ No newline at end of file\n" for line in lines))
    return "".join(chunks)


def _copy(pristine: Path, dest: Path) -> None:
    if dest.exists(): shutil.rmtree(dest)
    for rel, src in _files(pristine).items():
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(src.read_bytes().replace(b"\r\n", b"\n"))


def _localize(copy: Path) -> None:
    """Rewrite a copy's .go files to the local import paths (after the patch applied)."""
    for path in copy.rglob("*.go"):
        text = path.read_bytes().decode("utf-8")
        local = to_local(text)
        if local != text: path.write_bytes(local.encode("utf-8"))


def main(argv: list[str]) -> int:
    command = argv[1] if len(argv) > 1 else "check"
    failed = False
    for name, module in MODULES.items():
        version = _version(module)
        pristine, copy, patch = _pristine(module, version), THIRD / name, PATCHES / f"{name}.patch"
        if command == "sync":
            # patched in a temporary copy: a patch that does not apply leaves the old copy
            fresh = THIRD / f".{name}.sync"
            _copy(pristine, fresh)
            try:
                if patch.exists() and patch.stat().st_size:
                    subprocess.run(["git", "apply", "--whitespace=nowarn",
                                    f"--directory={fresh.relative_to(ROOT).as_posix()}", str(patch)],
                                   cwd=ROOT, check=True)
                _localize(fresh)
            except BaseException:
                shutil.rmtree(fresh, ignore_errors=True)
                raise
            if copy.exists(): shutil.rmtree(copy)
            fresh.rename(copy)
            print(f"synced {name} {version}")
        elif command == "diff":
            PATCHES.mkdir(parents=True, exist_ok=True)
            text = _diff(name, pristine, copy)
            patch.write_text(f"# {module} {version}\n" + text if text else "", encoding="utf-8", newline="\n")
            print(f"{name}: {text.count(chr(10)) if text else 0} patch lines")
        elif command == "check":
            if not copy.is_dir():
                print(f"MISSING {copy}"); failed = True; continue
            text = _diff(name, pristine, copy)
            want = f"# {module} {version}\n" + text if text else ""
            have = patch.read_text(encoding="utf-8").replace("\r\n", "\n") if patch.exists() else ""
            stray = _stray(copy)
            if stray:
                print(f"UNEXPECTED {name}: files outside the compared set: {', '.join(stray[:10])}"); failed = True
            elif want != have:
                print(f"MISMATCH {name}: copy differs from upstream {version} + {patch.name}; "
                      "run `python scripts/third_party.py diff` and review"); failed = True
            else:
                print(f"OK {name} {version} ({len(_files(copy))} files, {text.count(chr(10))} patch lines)")
        else:
            sys.exit(__doc__)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
