#!/usr/bin/env python3
"""Run the upstream test suites of the patched Go modules (native/third_party/<name>).

The copies in native/third_party have no tests (scripts/third_party.py drops them). For
every module this script builds a tree: the upstream module at the version in
native/third_party/versions.json, with its tests and testdata, the patched copy laid over
it (rewritten back to upstream's import paths), and `replace` lines to the other patched
copies (likewise rewritten, with upstream's go.mod, in <work>/_canonical). It applies native/third_party/upstream-tests/<name>.patch, the
changes to upstream tests that follow tamamo's deliberate changes (each marked with a
`tamamo:` comment), and runs `go test` per package, skipping the tests listed in
native/third_party/upstream-tests/skips.json ({"module": {"package": {"Test or
Test/Sub": "reason"}}}; a reason that starts with "-race only" skips the test only
with --race, one that starts with "flaky on Windows" only on Windows).

    python scripts/upstream_tests.py [run] [--modules fhttp,qpack] [--race] [--repeat N]
                                           [--work DIR | --keep] [--timeout 20m]
    python scripts/upstream_tests.py diff --work DIR   # rewrite the test patches from
                                                       # the _test.go files of a kept tree

Exit status of run: 0 when every package passes, 1 otherwise.
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import third_party as tp  # noqa: E402  (module list, versions, the compared file set)

TESTS = tp.THIRD / "upstream-tests"

# packages whose upstream tests run, per module (the ones that tamamo's patches touch)
PACKAGES = {
    "fhttp": [".", "./http2", "./httptrace"],
    "qpack": ["."],
    "quic-go-utls": [".", "./http3", "./internal/handshake", "./internal/protocol", "./internal/wire"],
    "utls": ["."],
    "tls-client": [".", "./cffi_src", "./tests"],
}

# packages that run only some tests: tls-client/tests mostly talks to real servers
# (tls.peet.ws, cloudflare, ...); these use local servers or no network at all
RUN_ONLY = {
    ("tls-client", "./tests"): [
        "TestClient_ProtocolChangeWithRacingRecovers",
        "TestClient_ProtocolChangeBetweenConnections",
        "TestClient_NoALPNThenHTTP1KeepsTheCachedTransport",
        "TestClient_ProtocolChangeUnderConcurrentLoad",
        "TestConfigValidation_.*",
        "TestClient_UseSameConnection",
        "TestClient_UseDifferentConnection",
        "TestClient_UseCompressedResponse",
        "TestClient_RedirectNoFollowWithSwitch",
        "TestClient_RedirectFollowWithSwitch",
        "TestClient_TestFailWithTimeout",
        "TestWebSocketEcho",
        "TestWebSocketWithHeaderOrder",
        "TestWebSocketWithoutHeaderOrder",
        "TestClient_SkipExistingCookiesOnClientSetCookies",
        "TestClient_ExcludeExpiredCookiesFromRequest",
        "TestGreaseSignatureSchemeIsRandom",
        "TestJA3",
    ],
}


def _rmtree(path: Path) -> None:
    root = os.path.abspath(path)

    def retry(func, p, _exc):
        # module cache files and folders are read-only: Windows refuses to delete such a
        # file, other systems a file in such a folder. The folder that holds the tree is
        # left as it is
        parent = os.path.dirname(os.path.abspath(p))
        if parent == root or parent.startswith(root + os.sep):
            os.chmod(parent, stat.S_IRWXU)
        os.chmod(p, stat.S_IWRITE | stat.S_IREAD | (stat.S_IEXEC if os.path.isdir(p) else 0))
        func(p)
    if path.exists():
        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=retry)
        else:
            shutil.rmtree(path, onerror=retry)


def _pristine(name: str) -> Path:
    module = tp.MODULES[name]
    return tp._pristine(module, tp._version(module))


def _overlay(name: str, dest: Path) -> None:
    """The patched copy's files, in upstream's import paths (the copies use the paths of
    the tamamo module, see third_party.to_local)."""
    for rel, src in sorted(tp._files(tp.THIRD / name).items()):
        data = src.read_bytes()
        if rel.endswith(".go"):
            data = tp.to_upstream(data.decode("utf-8")).encode("utf-8")
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        (dest / rel).write_bytes(data)


_canonical_done: set[Path] = set()


def _canonical(name: str, work: Path) -> Path:
    """A patched copy as a module of its own: upstream's go.mod + the overlay. The
    target of the `replace` lines of the other trees; built once per run."""
    dest = work / "_canonical" / name
    if dest not in _canonical_done:
        _rmtree(dest)
        dest.mkdir(parents=True)
        pristine = _pristine(name)
        for extra in ("go.mod", "go.sum"):
            if (pristine / extra).exists():
                (dest / extra).write_bytes((pristine / extra).read_bytes())
        _overlay(name, dest)
        _canonical_done.add(dest)
    return dest


def build_tree(name: str, dest: Path) -> None:
    """Upstream with its tests + the patched copy's files + replaces to the other copies."""
    pristine = _pristine(name)
    _rmtree(dest)
    shutil.copytree(pristine, dest, ignore=shutil.ignore_patterns(".git"))
    for p in [dest, *dest.rglob("*")]:
        os.chmod(p, stat.S_IWRITE | stat.S_IREAD | (stat.S_IEXEC if p.is_dir() else 0))
    upstream, local = tp._files(pristine), tp._files(tp.THIRD / name)
    for rel in sorted(set(upstream) - set(local)):
        (dest / rel).unlink()
    _overlay(name, dest)
    with open(dest / "go.mod", "a", encoding="utf-8", newline="\n") as fh:
        for other, mod in tp.MODULES.items():
            if other != name:
                fh.write(f"\nreplace {mod} => {_go_quote(_canonical(other, dest.parent).as_posix())}\n")


def _go_quote(text: str) -> str:
    """A Go string literal, for a go.mod path that may hold spaces."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def apply_tests_patch(name: str, tree: Path) -> None:
    patch = TESTS / f"{name}.patch"
    if not patch.exists() or not patch.stat().st_size:
        return
    # the tree is not a repository: keep git from finding one above it, so that the
    # paths in the patch are relative to the tree
    env = dict(os.environ, GIT_CEILING_DIRECTORIES=str(tree.parent))
    subprocess.run(["git", "apply", "--whitespace=nowarn", str(patch)], cwd=tree, env=env, check=True)


def _test_files(base: Path) -> dict[str, Path]:
    found = {}
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for name in sorted(filenames):
            if name.endswith("_test.go"):
                path = Path(dirpath) / name
                found[path.relative_to(base).as_posix()] = path
    return found


def diff_tests(name: str, tree: Path) -> str:
    """The changes of a tree's _test.go files to upstream's, as a patch."""
    upstream, local = _test_files(_pristine(name)), _test_files(tree)
    chunks = []
    for rel in sorted(set(upstream) | set(local)):
        a = tp._read(upstream[rel]) if rel in upstream else []
        b = tp._read(local[rel]) if rel in local else []
        if a == b and (rel in upstream) == (rel in local):
            continue
        fromfile = f"a/{rel}" if rel in upstream else "/dev/null"
        tofile = f"b/{rel}" if rel in local else "/dev/null"
        lines = list(difflib.unified_diff(a, b, fromfile, tofile, n=3))
        mode = ("new file mode 100644\n" if rel not in upstream else
                "deleted file mode 100644\n" if rel not in local else "")
        chunks.append(f"diff --git a/{rel} b/{rel}\n{mode}" + "".join(
            line if line.endswith("\n") else line + "\n\\ No newline at end of file\n" for line in lines))
    return "".join(chunks)


def _pattern(names: list[str]) -> str:
    """A -run/-skip regex for test names (Test or Test/Sub/...): alternatives of anchored,
    slash-separated elements; Go matches every element against its level of the name."""
    def element(part: str) -> str:
        return "^" + (part if part.endswith(".*") else re.escape(part)) + "$"
    return "|".join("/".join(element(p) for p in n.split("/")) for n in names)


def run_package(name: str, tree: Path, pkg: str, skips: dict[str, str], args) -> tuple[bool, float]:
    cmd = ["go", "test", "-count=1", f"-timeout={args.timeout}"]
    if args.race:
        cmd.append("-race")
    else:
        skips = {t: why for t, why in skips.items() if not why.startswith("-race only")}
    if sys.platform != "win32":
        skips = {t: why for t, why in skips.items() if not why.startswith("flaky on Windows")}
    run_only = RUN_ONLY.get((name, pkg))
    if run_only:
        cmd += ["-run", _pattern(run_only)]
    if skips:
        cmd += ["-skip", _pattern(sorted(skips))]
    cmd.append(pkg)
    env = dict(os.environ, GOFLAGS=(os.environ.get("GOFLAGS", "") + " -mod=mod").strip())
    if args.race:
        env["CGO_ENABLED"] = "1"
    print(f"\n=== {name} {pkg}: {' '.join(cmd)}", flush=True)
    start = time.monotonic()
    result = subprocess.run(cmd, cwd=tree, env=env)
    return result.returncode == 0, time.monotonic() - start


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("command", nargs="?", choices=["run", "diff"], default="run")
    parser.add_argument("--modules", help="comma-separated subset of " + ",".join(PACKAGES))
    parser.add_argument("--race", action="store_true", help="go test -race (needs cgo)")
    parser.add_argument("--repeat", type=int, default=1, help="run the suites N times")
    parser.add_argument("--timeout", default="20m", help="go test -timeout per package")
    where = parser.add_mutually_exclusive_group()
    where.add_argument("--work", type=Path,
                       help="directory for the trees, which are kept (default: a temp dir, removed)")
    where.add_argument("--keep", action="store_true", help="keep the temp dir of the trees, and print its path")
    args = parser.parse_args()

    names = args.modules.split(",") if args.modules else list(PACKAGES)
    unknown = [n for n in names if n not in PACKAGES or n not in tp.MODULES]
    if unknown:
        sys.exit(f"unknown module(s): {', '.join(unknown)}")

    if args.command == "diff":
        if not args.work:
            sys.exit("diff needs --work, the directory of trees kept by a run")
        for name in names:
            tree = args.work.resolve() / name
            if not tree.is_dir():
                print(f"no tree for {name} in {args.work}")
                continue
            text, patch = diff_tests(name, tree), TESTS / f"{name}.patch"
            if text:
                patch.write_text(text, encoding="utf-8", newline="\n")
            elif patch.exists():
                patch.unlink()
            print(f"{name}: {text.count(chr(10))} patch lines")
        return 0

    skips = json.loads((TESTS / "skips.json").read_text(encoding="utf-8"))
    bugs = [f"{m} {p} {t}" for m, pkgs in skips.items() if m in names for p, tests in pkgs.items()
            for t, why in tests.items() if why.upper().startswith("REAL BUG")]
    work = args.work.resolve() if args.work else Path(tempfile.mkdtemp(prefix="upstream-tests-"))
    work.mkdir(parents=True, exist_ok=True)
    results = []
    try:
        for name in names:
            tree = work / name
            build_tree(name, tree)
            apply_tests_patch(name, tree)
        for round_ in range(1, args.repeat + 1):
            for name in names:
                for pkg in PACKAGES[name]:
                    ok, took = run_package(name, work / name, pkg, skips.get(name, {}).get(pkg, {}), args)
                    results.append((round_, name, pkg, ok, took))
    finally:
        if args.work or args.keep:
            print(f"\ntrees kept in {work}", flush=True)
        else:
            _rmtree(work)

    print("\n=== summary")
    for round_, name, pkg, ok, took in results:
        print(f"{'ok  ' if ok else 'FAIL'} {name} {pkg}  {took:.1f}s" + (f"  (round {round_})" if args.repeat > 1 else ""))
    if bugs:
        print("\nskipped, marked as real bugs in tamamo's patches:\n  " + "\n  ".join(bugs))
    return 0 if all(ok for *_, ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
