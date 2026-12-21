"""The capture tooling: the state directory of scripts/device_capture.py, which holds the
capture CA's key, and what scripts/apple_capture.sh and scripts/android_capture.sh do
before they touch the machine, and how they undo their changes."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
APPLE = ROOT / "scripts" / "apple_capture.sh"
ANDROID = ROOT / "scripts" / "android_capture.sh"
WORKFLOWS = ROOT / ".github" / "workflows"

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
windows = pytest.mark.skipif(os.name != "nt", reason="Windows only")


@pytest.fixture
def device_capture():
    pytest.importorskip("aioquic")  # device_capture.py imports the HTTP/3 server
    sys.path.insert(0, str(ROOT / "scripts"))
    import device_capture

    return device_capture


@posix
def test_new_state_is_private(tmp_path, device_capture):
    state = tmp_path / "a" / "capture-ca"
    device_capture.private_dir(state)
    assert state.stat().st_mode & 0o777 == 0o700


@posix
def test_state_others_can_write_is_refused(tmp_path, device_capture):
    state = tmp_path / "capture-ca"
    state.mkdir()
    state.chmod(0o777)
    with pytest.raises(SystemExit, match="can be written by other users"):
        device_capture.private_dir(state)


@windows
def test_existing_state_warns_on_windows(tmp_path, capsys, device_capture):
    state = tmp_path / "capture-ca"
    state.mkdir()
    device_capture.private_dir(state)
    err = capsys.readouterr().err
    assert "not checked on Windows" in err and f'icacls "{state}"' in err


@windows
@pytest.mark.skipif(sys.version_info < (3, 13), reason="mkdir(mode=0o700) sets an ACL from Python 3.13")
def test_new_state_does_not_warn_on_windows(tmp_path, capsys, device_capture):
    state = tmp_path / "capture-ca"
    device_capture.private_dir(state)
    assert state.is_dir()
    assert capsys.readouterr().err == ""


# --- the shell scripts -------------------------------------------------------------


def find_bash() -> str | None:
    if os.name != "nt":
        return shutil.which("bash")
    # Git for Windows' bash, not WSL's C:\Windows\System32\bash.exe
    git = shutil.which("git")
    if git:
        for up in Path(git).resolve().parents:
            for bash in (up / "usr" / "bin" / "bash.exe", up / "bin" / "bash.exe"):
                if bash.is_file():
                    return str(bash)
    return None


BASH = find_bash()
needs_bash = pytest.mark.skipif(BASH is None, reason="no bash (on Windows: Git for Windows)")

# mktemp is the first command after the argument parsing that the scripts run: this one
# fails and prints what the script resolved, so the script exits before it changes
# anything; sudo fails too, should a regression get past it
STUBS = r"""
export START=$PWD
mktemp() { echo "mktemp: OUT=$OUT PWD=$PWD START=$START" >&2; return 1; }
sudo() { echo "sudo called" >&2; return 1; }
export -f mktemp sudo
exec bash "$@"
"""


def run_script(script: Path, *args: str, cwd: Path, out: str | None = None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "OUT"}
    if out is not None:
        env["OUT"] = out
    return subprocess.run(
        [BASH, "-c", STUBS, "bash", script.as_posix(), *args],
        cwd=cwd, env=env, capture_output=True, text=True, timeout=60,
    )


def resolved(proc: subprocess.CompletedProcess) -> dict[str, str]:
    m = re.search(r"mktemp: OUT=(.*) PWD=(.*) START=(.*)", proc.stderr)
    assert m, proc.stderr
    return dict(zip(("OUT", "PWD", "START"), m.groups()))


@needs_bash
@pytest.mark.parametrize("value", ["", ",", " , ", ",,"])
def test_apple_empty_download_list_is_a_usage_error(tmp_path, value):
    proc = run_script(APPLE, "--download", value, cwd=tmp_path)
    assert proc.returncode == 2, proc.stderr
    assert "usage:" in proc.stderr
    assert "mktemp:" not in proc.stderr and "sudo called" not in proc.stderr


@needs_bash
@pytest.mark.parametrize("script,args", [(APPLE, ()), (ANDROID, ("--no-okhttp",))], ids=["apple", "android"])
def test_out_resolves_like_state(tmp_path, script, args):
    # a relative OUT is taken from the directory the script was started in, as --state
    seen = resolved(run_script(script, *args, cwd=tmp_path, out="rel/out"))
    assert seen["OUT"] == seen["START"] + "/rel/out"
    assert seen["START"] != seen["PWD"]  # the script runs in the checkout
    # absolute: as it is; unset: captures in the checkout
    assert resolved(run_script(script, *args, cwd=tmp_path, out="/abs/out"))["OUT"] == "/abs/out"
    seen = resolved(run_script(script, *args, cwd=tmp_path))
    assert seen["OUT"] == seen["PWD"] + "/captures"


def function_body(script: Path, name: str) -> list[str]:
    lines = script.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(f"{name}() {{"))
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "}")
    return [line.strip() for line in lines[start + 1:end] if line.strip() and not line.strip().startswith("#")]


def definition(script: Path, name: str) -> str:
    """The source of the shell function NAME, from `NAME() {` to its closing brace."""
    lines = script.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(f"{name}() {{"))
    if lines[start].rstrip().endswith("}"):
        return lines[start]
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "}")
    return "\n".join(lines[start:end + 1])


def run_probe(probe: str, *args: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run([BASH, "-c", probe, "probe", *args], timeout=60, **kwargs)


@pytest.mark.parametrize("script", [APPLE, ANDROID], ids=["apple", "android"])
def test_cleanup_ignores_signals_first(script):
    # a second Ctrl+C or SIGTERM would end bash inside the trap and skip the undo, and so
    # would a write to a closed pipe: bash script 2>&1 | tee log, and Ctrl+C ends tee too
    m = re.match(r"trap '' ((?:[A-Z]+ ?)+)", function_body(script, "cleanup")[0])
    assert m and {"INT", "TERM", "HUP", "PIPE"} <= set(m.group(1).split())


# the trap line that cleanup starts with, then what an interrupted run piped into tee meets
# during the undo: Ctrl+C again, SIGTERM, a hang-up, and stdout and stderr whose reader is
# gone (the probe writes the end marker only if it gets there, a child only if it survives)
TRAP_PROBE = r"""
MARKER=$1
cleanup() {
  %s
  kill -INT $$; kill -TERM $$; kill -HUP $$
  sh -c 'echo "stderr, a closed pipe" >&2; echo child >> "$1"' sh "$MARKER"
  echo "stdout, a closed pipe"
  echo end >> "$MARKER"
}
trap cleanup EXIT
"""


@pytest.mark.skipif(os.name != "posix" or BASH is None, reason="POSIX signals and pipes")
@pytest.mark.parametrize("script", [APPLE, ANDROID], ids=["apple", "android"])
def test_cleanup_trap_survives_signals_and_a_closed_pipe(tmp_path, script):
    marker = tmp_path / "marker"
    read, write = os.pipe()
    os.close(read)  # the reader is gone before the probe writes: SIGPIPE, or EPIPE if ignored
    try:
        # restore_signals (the default) gives bash the default SIGPIPE, which Python ignores
        proc = run_probe(TRAP_PROBE % function_body(script, "cleanup")[0], str(marker),
                         stdin=subprocess.DEVNULL, stdout=write, stderr=write)
    finally:
        os.close(write)
    assert (marker.read_text() if marker.exists() else "") == "child\nend\n", proc.returncode


def test_apple_cleanup_deletes_the_simulator_last():
    body = function_body(APPLE, "cleanup")

    def first(text: str) -> int:
        return next(i for i, line in enumerate(body) if text in line)

    assert first("kill \"$SERVER\"") == 1
    sim = first("sim_delete")
    assert sim == len(body) - 1
    assert not any("simctl" in line for line in body)  # only through sim_delete
    # Ctrl+C ends the undo again only for the simulator, after everything else
    assert [line for line in body if line.startswith("trap ")] == [body[0], "trap - INT TERM HUP"]
    reset = body.index("trap - INT TERM HUP")
    assert reset == sim - 1
    for step in ("remove-trusted-cert", "delete-certificate", "rule_restore", "/etc/hosts", 'rm -rf "$TMP_STATE"',
                 'rm -rf "$WORK"'):
        assert first(step) < reset, step


def test_apple_rule_is_open_only_around_trust_changes():
    text = APPLE.read_text(encoding="utf-8")
    # set to allow in one place only, which sets RULE=1 first
    assert text.count("authorizationdb write com.apple.trust-settings.admin allow") == 1
    body = function_body(APPLE, "rule_allow")
    assert body.index("RULE=1") < next(i for i, line in enumerate(body) if line.endswith(" allow"))
    # the macOS phase: allow, add-trusted-cert, write back, before the Safari rounds
    mac = text[text.index('if [ "$MAC" = 1 ]'):text.index("for ROUND in")]
    calls = [line.strip().split()[0] for line in mac.splitlines()
             if re.match(r"\s*(rule_allow|rule_restore|sudo security add-trusted-cert)\b", line)]
    assert calls == ["rule_allow", "sudo", "rule_restore"]
    # cleanup: allow only around remove-trusted-cert, and the CA is deleted only after it
    cleanup = "\n".join(function_body(APPLE, "cleanup"))
    assert re.search(r"rule_allow\nif sudo security remove-trusted-cert [^\n]*; then\nrule_restore\n"
                     r"sudo security delete-certificate", cleanup), cleanup
    assert re.search(r"undo_failed \"the CA \(SHA-1 \$CA_SHA1\): could not list", cleanup)


def test_apple_stops_when_the_rule_cannot_be_set():
    # add-trusted-cert runs only once the rule is allow; otherwise the run ends, and cleanup
    # writes back whatever rule_allow may have changed
    text = APPLE.read_text(encoding="utf-8")
    mac = text[text.index('if [ "$MAC" = 1 ]'):text.index("for ROUND in")]
    m = re.search(r"\n\s*rule_allow \|\| \{\n([^}]*)\}\n\s*sudo security add-trusted-cert ", mac)
    assert m and re.search(r"\n\s*exit 1\n", m.group(1)), mac


# rule_allow and rule_restore with security and sudo stubbed: the rule now is in
# $WORK/current.plist, and writing the saved rule back fails if $WORK/fail exists
RULE_PROBE = r"""
WORK=$1 RULE=0 KEEP=0
security() {
  case "$1 $2 ${4-}" in
    "authorizationdb read "*) cat "$WORK/current.plist" ;;
    "authorizationdb write allow") echo "write allow" >> "$WORK/calls" ;;
    "authorizationdb write "*) cat > /dev/null; echo "write back" >> "$WORK/calls"; [ ! -e "$WORK/fail" ] ;;
  esac
}
sudo() { "$@"; }
%s
rule_allow && rule_restore
echo "RULE=$RULE KEEP=$KEEP"
"""
RULE_DEFAULT = ("<dict>\n\t<key>class</key>\n\t<string>rule</string>\n\t<key>rule</key>\n\t<array>\n"
                "\t\t<string>authenticate-admin</string>\n\t</array>\n</dict>\n")
RULE_ALLOW = RULE_DEFAULT.replace("authenticate-admin", "allow")
RESTORE_DEFAULT = ("/usr/libexec/PlistBuddy -x -c 'Print :rights:com.apple.trust-settings.admin' "
                   "/System/Library/Security/authorization.plist > /tmp/trust-admin.plist && "
                   "sudo security authorizationdb write com.apple.trust-settings.admin < /tmp/trust-admin.plist")


def run_rule_probe(work: Path, rule: str, fail: bool = False) -> tuple[str, list[str]]:
    work.mkdir()
    (work / "current.plist").write_text(rule, encoding="utf-8", newline="\n")
    if fail:
        (work / "fail").touch()
    defs = "\n".join(definition(APPLE, name) for name in ("undo_failed", "rule_allow", "rule_restore"))
    proc = run_probe(RULE_PROBE % defs, work.as_posix(), capture_output=True, text=True)
    return proc.stdout, (work / "calls").read_text(encoding="utf-8").splitlines()


@needs_bash
def test_apple_rule_default_is_written_back_quietly(tmp_path):
    out, calls = run_rule_probe(tmp_path / "work", RULE_DEFAULT)
    assert out == "RULE=0 KEEP=0\n"
    assert calls == ["write allow", "write back"]


@needs_bash
def test_apple_rule_already_allow_is_reported(tmp_path):
    # tamamo 0.6.1 set the rule to allow and left it so: the run writes back what it found,
    # but says so and how to restore the system default
    out, calls = run_rule_probe(tmp_path / "work", RULE_ALLOW)
    lines = out.splitlines()
    assert lines[0].startswith("::warning::the rule com.apple.trust-settings.admin was allow already")
    assert "0.6.1" in lines[0]
    assert lines[1:] == [RESTORE_DEFAULT, "RULE=0 KEEP=0"]
    assert calls == ["write allow", "write back"]


@needs_bash
def test_apple_rule_write_back_failure_names_the_command(tmp_path):
    work = tmp_path / "work"
    out, calls = run_rule_probe(work, RULE_DEFAULT, fail=True)
    assert calls == ["write allow", "write back"]
    lines = out.splitlines()
    assert lines[0].startswith("::warning::could not undo: the rule com.apple.trust-settings.admin, "
                               "which may still be allow")
    write_back = ("sudo security authorizationdb write com.apple.trust-settings.admin "
                  f'< "{work.as_posix()}/rule.plist"')
    # cleanup tries again, and keeps $WORK with the saved rule
    assert lines[1:] == [write_back, "RULE=1 KEEP=1"]
    assert (work / "rule.plist").read_text(encoding="utf-8") == RULE_DEFAULT


def test_apple_screenshot_only_in_ci():
    lines = [line for line in APPLE.read_text(encoding="utf-8").splitlines() if "screencapture" in line
             and not line.strip().startswith("#")]
    assert lines and all('[ -n "${CI:-}" ]' in line for line in lines)


def test_android_flags_set_before_the_change():
    text = ANDROID.read_text(encoding="utf-8")
    assert text.index('GRANTED="$GRANTED $pkg"') < text.index("pm grant")
    assert text.index("UNINSTALL=1") < text.index('adb install -g -R "$APK"')


def adb_installs(text: str) -> list[tuple[str, set[str]]]:
    """Every adb install command in a script, with the letters of its short options:
    -r -g, -g -r and -rg all give {"r", "g"}."""
    found = []
    for line in text.splitlines():
        code = re.sub(r"(?:^|\s)#.*", "", line)
        m = re.search(r"\badb\b.*?\binstall(?:-multiple)?\s+(.*)", code)
        if m:
            found.append((line.strip(), set("".join(re.findall(r"(?<!\S)-([A-Za-z]+)", m.group(1))))))
    return found


def test_android_installs_do_not_grant_a_replacement_every_permission():
    installs = adb_installs(ANDROID.read_text(encoding="utf-8"))
    for line, flags in installs:
        # -g grants every runtime permission, and -r lets that land on an app installed before
        assert not {"r", "g"} <= flags, line
    # a snapshot installed before is replaced without -g; a fresh install has -g and -R, which
    # refuses to replace one installed meanwhile
    assert dict(installs) == {'adb install -r "$APK" && INSTALLED=1': {"r"},
                              'if adb install -g -R "$APK"; then': {"g", "R"}}


@pytest.mark.parametrize("line,combined", [('adb install -r -g "$APK"', True), ('adb install -g -r "$APK"', True),
                                           ('adb install -rg "$APK"', True), ('adb -s x install -gr a.apk', True),
                                           ('adb install -g -R "$APK"', False), ('adb uninstall -r -g x', None)])
def test_adb_installs_finds_combined_options(line, combined):
    found = adb_installs(f"{line}\n# adb install -r -g in a comment\n")
    assert ([{"r", "g"} <= flags for _, flags in found] or [None]) == [combined]


# cleanup with every undo step due, adb and timeout stubbed: they log their arguments
ADB_PROBE = r"""
set -uo pipefail
adb() { echo "adb $*" >> "$LOG"; }
fake_timeout() { echo "timeout $*" >> "$LOG"; }
%s
TOUCHED=1 GRANTED=" a b" STAYON=1 HASH=h UNINSTALL=1 UNROOT=1 SERVER= STATE= WORK=
DEV=/data/local/tmp SNAP_PKG=org.chromium.chrome
cleanup
"""
UNDO_ADB = ["shell am clear-debug-app",
            "shell pm revoke a android.permission.POST_NOTIFICATIONS",
            "shell pm revoke b android.permission.POST_NOTIFICATIONS",
            "shell settings put global stay_on_while_plugged_in 1",
            "shell rm -f /data/local/tmp/chrome-command-line /data/local/tmp/tamamo-ca.pem "
            "/data/local/tmp/okcap.jar",
            "shell rm -f /data/misc/user/0/cacerts-added/h.0",
            "uninstall org.chromium.chrome",
            "unroot"]


@needs_bash
@pytest.mark.parametrize("timeout", ["fake_timeout", ""], ids=["timeout", "no-timeout"])
def test_android_cleanup_runs_adb_through_timeout(tmp_path, timeout):
    # Ctrl+C is ignored during the undo: with timeout, an emulator that stopped answering
    # holds every adb command for 30 seconds at most
    text = ANDROID.read_text(encoding="utf-8")
    defs = "\n".join([next(line for line in text.splitlines() if line.startswith("ADB=")),
                      definition(ANDROID, "dsh"), definition(ANDROID, "cleanup")])
    log = tmp_path / "log"
    env = dict(os.environ, LOG=log.as_posix(), TIMEOUT=timeout)
    run_probe(ADB_PROBE % defs, env=env, capture_output=True)
    prefix = "timeout 30 adb " if timeout else "adb "
    assert log.read_text(encoding="utf-8").splitlines() == [prefix + step for step in UNDO_ADB]


def test_gitignore_leaves_out_capture_dirs_anywhere():
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    paths = ["capture-ca/ca.key", "captures/capture-x.jsonl",
             "scripts/capture-ca/ca.key", "scripts/captures/capture-x.jsonl"]
    proc = subprocess.run(["git", "check-ignore", "--no-index", *paths], cwd=ROOT,
                          capture_output=True, text=True, timeout=60)
    assert sorted(proc.stdout.split()) == sorted(paths), proc.stdout + proc.stderr


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _key(line: str) -> tuple[int, str | None]:
    """The column of the mapping key in a YAML line, after a `- ` if any, and the key."""
    m = re.match(r"(\s*(?:-\s+)?)([\w.-]+):(?:\s|$)", line)
    return (len(m.group(1)), m.group(2)) if m else (_indent(line), None)


def checkouts_keeping_credentials(text: str) -> tuple[int, list[int]]:
    """The steps of a workflow that use actions/checkout, read by indentation (CI has no
    PyYAML): how many there are, and the lines of those whose `with:` lacks
    `persist-credentials: false`."""
    lines = [re.sub(r"(?:^|\s)#.*", "", line).rstrip() for line in text.splitlines()]
    count, keeping = 0, []
    for i, line in enumerate(lines):
        col, key = _key(line)
        if key != "uses" or not re.match(r"[\"']?actions/checkout@", line[col + len("uses:"):].strip()):
            continue
        count += 1
        start = i  # the step's `- `, on this line or above it
        while start > 0 and not (lines[start].lstrip().startswith("- ") and _key(lines[start])[0] == col):
            start -= 1
        end = i + 1  # the step ends at a line indented less than its keys
        while end < len(lines) and (not lines[end].strip() or _indent(lines[end]) >= col):
            end += 1
        step = lines[start:end]
        ok = False
        for j, with_line in enumerate(step):
            if _key(with_line) == (col, "with") and with_line.endswith("with:"):
                body = []
                for child in step[j + 1:]:
                    if child.strip() and _indent(child) <= col:
                        break
                    body.append(child)
                indent = min((_indent(child) for child in body if child.strip()), default=-1)
                ok = any(_indent(child) == indent and re.fullmatch(r"\s*persist-credentials:\s*false", child)
                         for child in body)
        if not ok:
            keeping.append(i + 1)
    return count, keeping


def test_checkouts_do_not_persist_credentials():
    total = 0
    for path in sorted(WORKFLOWS.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        count, keeping = checkouts_keeping_credentials(text)
        assert not keeping, f"{path.name}, lines {keeping}: a checkout without persist-credentials: false"
        # every checkout is read as a step: one in another form would not be checked
        assert count == len(re.findall(r"^[^#\n]*\buses:\s*[\"']?actions/checkout@", text, re.M)), path.name
        total += count
    assert total


@pytest.mark.parametrize("step,ok", [
    ("- uses: actions/checkout@v7\n  with:\n    persist-credentials: false  # why\n", True),
    ("- name: get\n  uses: 'actions/checkout@v7'\n  with:\n    lfs: true\n    persist-credentials: false\n", True),
    ("- uses: actions/checkout@v7\n", False),
    ("- uses: actions/checkout@v7\n  with:\n    fetch-depth: 0\n", False),
    ("- uses: actions/checkout@v7\n  with:\n    persist-credentials: true\n", False),
    ("- uses: actions/checkout@v7\n  with:\n    # persist-credentials: false\n    fetch-depth: 0\n", False),
    ("- uses: actions/checkout@v7\n  env:\n    persist-credentials: false\n", False),
    ("- uses: actions/checkout@v7\n  with:\n    a:\n      persist-credentials: false\n", False),
    ("- uses: actions/checkout@v7\n- uses: actions/setup-go@v7\n  with:\n    persist-credentials: false\n", False),
], ids=["set", "after-name", "no-with", "other-input", "true", "comment", "env", "nested", "next-step"])
def test_checkout_check_finds_persisted_credentials(step, ok):
    count, keeping = checkouts_keeping_credentials("jobs:\n  a:\n    steps:\n" + textwrap.indent(step, "      "))
    assert count == 1 and (not keeping) == ok
