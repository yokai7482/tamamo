"""The capture tooling: the state directory of scripts/device_capture.py, which holds the
capture CA's key, and what scripts/apple_capture.sh and scripts/android_capture.sh do
before they touch the machine, and how they undo their changes."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import signal
import ssl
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


# the step of a script that writes env.txt, run with the script's traps: every command of
# the step is stubbed and prints its name, the first one sends SIGTERM to the script, and
# cleanup prints a warning and an error, as an undo that failed does, and exits with 3
ENV_PROBE = r"""
set -uo pipefail
OUT=$1 SIG= LEFT=0
cleanup() {
  trap '' INT TERM HUP PIPE
  trap - EXIT
  echo "::warning::could not undo: something"
  echo "an error of the undo" >&2
  exit 3
}
%s
step() {
  [ -e "$OUT/signalled" ] || { : > "$OUT/signalled"; kill -s TERM $$; }
  echo "$*"
}
for c in sw_vers uname xcodebuild xcrun dsh version; do eval "$c() { step $c \"\$@\"; }"; done
%s
echo "after the step"
"""


def env_step(script: Path) -> str:
    """The step of SCRIPT that writes env.txt, from its first line to the redirection."""
    lines = script.read_text(encoding="utf-8").splitlines()
    end = next(i for i, line in enumerate(lines) if line.endswith('> "$OUT/env.txt" 2>&1'))
    start = end
    while lines[start][:1] not in ("(", "{"):
        start -= 1
    return "\n".join(lines[start:end + 1])


@needs_bash
@pytest.mark.parametrize("script", [APPLE, ANDROID], ids=["apple", "android"])
def test_signal_while_env_txt_is_written_reaches_the_terminal(tmp_path, script):
    # a signal while the output goes to env.txt: the undo, which the trap runs, writes its
    # warnings to the script's output, not into env.txt, where nobody would see them
    traps = "\n".join(line for line in script.read_text(encoding="utf-8").splitlines()
                      if line.startswith(("trap cleanup EXIT", "trap 'SIG=")))
    proc = run_probe(ENV_PROBE % (traps, env_step(script)), tmp_path.as_posix(), stdin=subprocess.DEVNULL,
                     capture_output=True, text=True)
    assert (tmp_path / "signalled").exists(), proc.stdout + proc.stderr  # the step ran, with the stubs
    env = (tmp_path / "env.txt").read_text(encoding="utf-8")
    assert "could not undo" not in env and "an error of the undo" not in env, env
    assert proc.stdout.splitlines() == ["::warning::could not undo: something"], proc.stdout
    assert proc.stderr.splitlines() == ["an error of the undo"], proc.stderr
    assert proc.returncode == 3


def test_apple_cleanup_deletes_the_simulator_last():
    body = function_body(APPLE, "cleanup")

    def first(text: str) -> int:
        return next(i for i, line in enumerate(body) if text in line)

    # once: a signal trap runs it, and then the EXIT trap would run it again
    assert body[1] == "trap - EXIT"
    assert first("kill \"$SERVER\"") == 2
    sim = first("sim_delete")
    # after it, only the exit status: 3 if something could not be undone
    assert body[sim + 1:] == ['[ "$LEFT" = 0 ] || exit 3', '[ -z "$SIG" ] || { trap - "$SIG"; kill -s "$SIG" $$; }']
    assert not any("simctl" in line for line in body)  # only through sim_delete
    # Ctrl+C reaches the undo again only for the simulator, after everything else, and is
    # noted for the exit status
    noted = "trap 'SIG=INT' INT; trap 'SIG=TERM' TERM; trap 'SIG=HUP' HUP"
    assert [line for line in body if line.startswith("trap ")] == [body[0], "trap - EXIT", noted]
    reset = body.index(noted)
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
    # (not tried without allow: it would fail, or ask in a dialog)
    assert re.search(r"if ! rule_allow; then\nundo_failed \"the CA \(SHA-1 \$CA_SHA1\) and its trust setting, [^\n]*\n"
                     r"[^\n]*\nelif sudo security remove-trusted-cert [^\n]*; then\nrule_restore\n"
                     r"sudo security delete-certificate", cleanup), cleanup
    assert re.search(r"undo_failed \"the CA \(SHA-1 \$CA_SHA1\): could not list", cleanup)


def test_apple_stops_when_the_rule_cannot_be_set():
    # add-trusted-cert runs only once the rule is allow; otherwise the run ends, and cleanup
    # writes back whatever rule_allow may have changed
    text = APPLE.read_text(encoding="utf-8")
    mac = text[text.index('if [ "$MAC" = 1 ]'):text.index("for ROUND in")]
    m = re.search(r"\n\s*rule_allow \|\| \{\n([^}]*)\}\n\s*sudo security add-trusted-cert ", mac)
    assert m and re.search(r"\n\s*exit 1\n", m.group(1)), mac


# rule_check, rule_allow and rule_restore with security and sudo stubbed, in the order of
# the script (the rule is checked at the start, then read, set to allow and written back):
# the rule is in $WORK/current.plist, writing the saved rule back fails if $WORK/fail
# exists, and $WORK/restored.plist is a rule restored in another terminal after the check
RULE_PROBE = r"""
WORK=$1 RULE=0 KEEP=0 LEFT=0
security() {
  case "$1 $2 ${4-}" in
    "authorizationdb read "*) cat "$WORK/current.plist" ;;
    "authorizationdb write allow") echo "write allow" >> "$WORK/calls"; echo '<string>allow</string>' > "$WORK/current.plist" ;;
    "authorizationdb write "*)
      echo "write back" >> "$WORK/calls"
      if [ -e "$WORK/fail" ]; then cat > /dev/null; return 1; fi
      cat > "$WORK/current.plist" ;;
  esac
}
sudo() { "$@"; }
%s
rule_check
[ ! -e "$WORK/restored.plist" ] || mv "$WORK/restored.plist" "$WORK/current.plist"
rule_allow && rule_restore
echo "rc=$? RULE=$RULE KEEP=$KEEP"
"""
RULE_DEFAULT = ("<dict>\n\t<key>class</key>\n\t<string>rule</string>\n\t<key>rule</key>\n\t<array>\n"
                "\t\t<string>authenticate-admin</string>\n\t</array>\n</dict>\n")
RULE_ALLOW = RULE_DEFAULT.replace("authenticate-admin", "allow")
# a pipe, not a file in /tmp, which another user of the Mac could have made first
RESTORE_DEFAULT = ("/usr/libexec/PlistBuddy -x -c 'Print :rights:com.apple.trust-settings.admin' "
                   "/System/Library/Security/authorization.plist | "
                   "sudo security authorizationdb write com.apple.trust-settings.admin")
RULE_WARNING = "::warning::the rule com.apple.trust-settings.admin is allow:"


def run_rule_probe(work: Path, rule: str, fail: bool = False, restored: str = "") -> tuple[str, list[str]]:
    work.mkdir()
    (work / "current.plist").write_text(rule, encoding="utf-8", newline="\n")
    if fail:
        (work / "fail").touch()
    if restored:
        (work / "restored.plist").write_text(restored, encoding="utf-8", newline="\n")
    defs = "\n".join(definition(APPLE, name)
                     for name in ("undo_failed", "rule_save", "rule_check", "rule_allow", "rule_restore"))
    proc = run_probe(RULE_PROBE % defs, work.as_posix(), capture_output=True, text=True)
    return proc.stdout, (work / "calls").read_text(encoding="utf-8").splitlines()


@needs_bash
def test_apple_rule_default_is_written_back_quietly(tmp_path):
    work = tmp_path / "work"
    out, calls = run_rule_probe(work, RULE_DEFAULT)
    assert out == "rc=0 RULE=0 KEEP=0\n"
    assert calls == ["write allow", "write back"]
    assert (work / "current.plist").read_text(encoding="utf-8") == RULE_DEFAULT


@needs_bash
def test_apple_rule_already_allow_is_reported_once(tmp_path):
    # tamamo 0.6.1 set the rule to allow and left it so: the run writes back what it found,
    # but says so, once, and how to restore the system default
    work = tmp_path / "work"
    out, calls = run_rule_probe(work, RULE_ALLOW)
    lines = out.splitlines()
    assert lines[0].startswith(RULE_WARNING) and "0.6.1" in lines[0]
    assert "after this run ends, it is still allow" in lines[0]
    assert lines[1] == RESTORE_DEFAULT
    assert "docs/development.md" in lines[2]
    assert lines[3:] == ["rc=0 RULE=0 KEEP=0"]
    assert calls == ["write allow", "write back"]
    assert (work / "current.plist").read_text(encoding="utf-8") == RULE_ALLOW


@needs_bash
def test_apple_rule_restored_after_the_warning_stays_restored(tmp_path):
    # the warning asks to restore the rule: restored in another terminal after it, the rule
    # is read again before it is set to allow, and the restored rule is written back
    work = tmp_path / "work"
    out, calls = run_rule_probe(work, RULE_ALLOW, restored=RULE_DEFAULT)
    assert out.splitlines()[0].startswith(RULE_WARNING)
    assert out.splitlines()[3:] == ["rc=0 RULE=0 KEEP=0"]
    assert calls == ["write allow", "write back"]
    assert (work / "current.plist").read_text(encoding="utf-8") == RULE_DEFAULT


@needs_bash
def test_apple_rule_write_back_failure_leaves_the_rule_open(tmp_path):
    # rule_restore says so with its status; the main path stops on it, cleanup reports it
    work = tmp_path / "work"
    out, calls = run_rule_probe(work, RULE_DEFAULT, fail=True)
    assert calls == ["write allow", "write back"]
    assert out == "rc=1 RULE=1 KEEP=0\n"
    assert (work / "rule.plist").read_text(encoding="utf-8") == RULE_DEFAULT


# The whole of apple_capture.sh, with every command that would touch the Mac stubbed by an
# exported function, and /etc/hosts replaced by hosts.test in the copy that runs. The
# state is in files in $M: the rule, the SHA-1 of the certificates in the System keychain
# and of those with a trust setting, and a log of the calls. A trust setting changes only
# while the rule is allow. $M/fail-STEP makes a step fail (always, only the first time if
# the file holds "once", or from the first Safari round on if it holds "after-open"): read
# (reading the rule), allow (setting the rule to allow), writeback (writing the saved rule
# back), list (find-certificate), delete (delete-certificate). With KILL_AT_OPEN set, the
# run gets SIGTERM when it opens Safari. $M/restore-at-sw_vers is a rule restored in
# another terminal after the warning at the start: it becomes the rule when the run reads
# the macOS version, before the CA is added; $M/restore-at-open becomes the rule when the
# run opens Safari, between the add and the undo.
APPLE_STUBS = r"""
log() { echo "$*" >> "$M/log"; }
fails() {  # $M/fail-STEP: always, once, or after-open (from the first Safari round on)
  [ -e "$M/fail-$1" ] || return 1
  case $(cat "$M/fail-$1") in
    once) rm "$M/fail-$1" ;;
    after-open) [ -e "$M/opened" ] ;;
  esac
}
restore() {  # the rule restored in another terminal when the run reaches $1
  [ ! -e "$M/restore-at-$1" ] || mv "$M/restore-at-$1" "$M/rule"
}
allowed() { grep -q '<string>allow</string>' "$M/rule"; }  # else a dialog, or an error
sha1() { openssl x509 -in "$1" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g' | tr a-f A-F; }
security() {
  log "security $*"
  local h
  case "$1 $2" in
    "authorizationdb read") fails read && return 1; cat "$M/rule" ;;
    "authorizationdb write")
      if [ "${4-}" = allow ]; then
        fails allow && return 1
        echo '<string>allow</string>' > "$M/rule"
      else
        fails writeback && { cat > /dev/null; return 1; }
        cat > "$M/rule"
      fi ;;
    "find-certificate -a") fails list && return 1; sed 's/^/SHA-1 hash: /' "$M/keychain" ;;
    "add-trusted-cert -d")
      allowed || return 1
      h=$(sha1 "${!#}"); echo "$h" >> "$M/keychain"; echo "$h" >> "$M/trust" ;;
    "remove-trusted-cert -d")
      allowed || return 1
      h=$(sha1 "$3")
      grep -qx "$h" "$M/trust" || return 1
      grep -vx "$h" "$M/trust" > "$M/t"; mv "$M/t" "$M/trust" ;;
    "delete-certificate -Z")
      fails delete && return 1
      grep -vx "$3" "$M/keychain" > "$M/k"; mv "$M/k" "$M/keychain" ;;
    *) return 1 ;;
  esac
}
sudo() {
  log "sudo $*"
  case $1 in
    security) "$@" ;;
    tee) [ "${!#}" = hosts.test ] && "$@" ;;
    *) return 1 ;;
  esac
}
python3() {  # the server: its CA in --state, and port 8443 open for nc
  local state=
  [ "$1 ${2-}" = "scripts/device_capture.py serve" ] || return 0
  while [ $# -gt 0 ]; do [ "$1" = --state ] && state=$2; shift; done
  mkdir -p "$state"
  [ -e "$state/ca.pem" ] || cp "$M/ca.pem" "$state/ca.pem"
  : > "$M/serving"
}
nc() { [ -e "$M/serving" ]; }
open() {  # Safari reaches /auto/done
  log "open $*"
  : > "$M/opened"
  restore open
  echo '{"path": "/auto/done"}' >> "$OUT/capture-1.jsonl"
  [ -z "${KILL_AT_OPEN-}" ] || kill -TERM $$
}
xcrun() { log "xcrun $*"; }
sw_vers() { restore sw_vers; echo 15.0; }
xcodebuild() { echo Xcode; }
swiftc() { return 1; }
curl() { :; }
osascript() { :; }
screencapture() { log "screencapture $*"; }
sleep() { command sleep 0.1; }
export -f log fails restore allowed sha1 security sudo python3 nc open xcrun sw_vers xcodebuild swiftc curl
export -f osascript
export -f screencapture sleep
exec bash "$@"
"""
# a CA for the stubs, made with openssl req -x509 (P-256, CN tamamo capture test)
TEST_CA = """-----BEGIN CERTIFICATE-----
MIIBkzCCATmgAwIBAgIUC9Klz02AtdUx1rewOZ/XjkkPCwwwCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTdGFtYW1vIGNhcHR1cmUgdGVzdDAgFw0yNjEyMjExOTA1MDZa
GA8yMTI2MTEyNzE5MDUwNlowHjEcMBoGA1UEAwwTdGFtYW1vIGNhcHR1cmUgdGVz
dDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBCfcV4b3i5m4q3PcZiyMUDF8R33
trUIzsMg4uz4TjdA6vinCRsEnPUVfJgh9fVEpSxgkDVxTIg7WlK8s18+5BmjUzBR
MB0GA1UdDgQWBBSFHM/di2DicEiADCxF8fl6c1cBzTAfBgNVHSMEGDAWgBSFHM/d
i2DicEiADCxF8fl6c1cBzTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gA
MEUCIBjXsoVmrxLbpAnOi0JUnx4UMXYiLYf9wRIvqKuE3w10AiEA5ZylKBgxAn7+
QyQdyaJXhcRuEkeQyI+OGnQw1XYmQPQ=
-----END CERTIFICATE-----
"""
TEST_CA_SHA1 = hashlib.sha1(ssl.PEM_cert_to_DER_cert(TEST_CA)).hexdigest().upper()


class AppleRun:
    def __init__(self, tmp_path: Path, proc: subprocess.CompletedProcess):
        self.m, self.proc = tmp_path / "m", proc
        self.lines = proc.stdout.splitlines()

    def state(self, name: str) -> str:
        path = self.m / name
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def after(self, start: str) -> str:
        """The line after the first that starts with START."""
        i = next(i for i, line in enumerate(self.lines) if line.startswith(start))
        return self.lines[i + 1]


def tool_path() -> str:
    """PATH for bash with openssl, sed and find; skips the test without openssl."""
    path = os.environ.get("PATH", "")
    if os.name == "nt":  # Git's find, sed and openssl before Windows' own find
        path = str(Path(BASH).parent) + os.pathsep + path
    if shutil.which("openssl", path=path) is None:
        pytest.skip("no openssl")
    return path


def run_apple(tmp_path: Path, *args: str, rule: str = RULE_DEFAULT, fail: dict[str, str] | None = None,
              keychain: str = "", restore: str = "", restore_at: str = "sw_vers", **env: str) -> AppleRun:
    tree, m, tmp = tmp_path / "tree", tmp_path / "m", tmp_path / "tmp"
    for d in (tree / "scripts", m, tmp):
        d.mkdir(parents=True)
    script = tree / "scripts" / "apple_capture.sh"
    script.write_text(APPLE.read_text(encoding="utf-8").replace("/etc/hosts", "hosts.test"),
                      encoding="utf-8", newline="\n")
    (tree / "hosts.test").write_text("127.0.0.1 localhost\n", encoding="utf-8", newline="\n")
    for name, text in [("rule", rule), ("ca.pem", TEST_CA), ("keychain", keychain), ("trust", keychain)]:
        (m / name).write_text(text, encoding="utf-8", newline="\n")
    if restore:
        (m / f"restore-at-{restore_at}").write_text(restore, encoding="utf-8", newline="\n")
    for step, how in (fail or {}).items():
        (m / f"fail-{step}").write_text(how, encoding="utf-8", newline="\n")
    path = tool_path()
    base = {k: v for k, v in os.environ.items() if k not in ("CI", "OUT", "KILL_AT_OPEN")}
    proc = subprocess.run(
        [BASH, "-c", APPLE_STUBS, "bash", script.as_posix(), *args], cwd=tree, capture_output=True, text=True,
        timeout=300, env=dict(base, PATH=path, M=m.as_posix(), OUT=(tmp_path / "out").as_posix(),
                              TMPDIR=tmp.as_posix(), **env))
    return AppleRun(tmp_path, proc)


@needs_bash
@pytest.mark.parametrize("args", [("--no-mac",), (), ("--state", "STATE")], ids=["no-mac", "adds-ca", "ca-trusted"])
def test_apple_rule_allow_is_reported_whatever_the_options(tmp_path, args):
    # a Mac left at allow by tamamo 0.6.1 hears of it also when this run does not add a CA:
    # with --no-mac, or with the CA of --state in the keychain already
    keychain = ""
    if "STATE" in args:
        state = tmp_path / "state"
        state.mkdir()
        (state / "ca.pem").write_text(TEST_CA, encoding="utf-8", newline="\n")
        args, keychain = ("--state", state.as_posix()), TEST_CA_SHA1 + "\n"
    run = run_apple(tmp_path, "--no-sim", *args, rule=RULE_ALLOW, keychain=keychain)
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert len([line for line in run.lines if line.startswith(RULE_WARNING)]) == 1, run.proc.stdout
    assert run.after(RULE_WARNING) == RESTORE_DEFAULT
    assert "/tmp/" not in run.proc.stdout
    # left as it was found, and the keychain too
    assert run.state("rule") == RULE_ALLOW
    assert run.state("keychain") == run.state("trust") == keychain
    assert ("open -a Safari https://tamamo-capture.test:8443/auto" in run.state("log")) == ("--no-mac" not in args)


@needs_bash
@pytest.mark.parametrize("restore_at", ["sw_vers", "open"], ids=["before-the-ca", "during-safari"])
def test_apple_rule_restored_during_the_run_stays_restored(tmp_path, restore_at):
    # the warning at the start asks to restore the rule; restored in another terminal,
    # before the CA is added or during the Safari round, between the add and the undo, it
    # is what the run writes back: each change of the trust settings reads the rule again
    run = run_apple(tmp_path, "--no-sim", rule=RULE_ALLOW, restore=RULE_DEFAULT, restore_at=restore_at)
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert len([line for line in run.lines if line.startswith(RULE_WARNING)]) == 1, run.proc.stdout
    assert "open -a Safari" in run.state("log")
    # allow for add-trusted-cert, and again for remove-trusted-cert on exit
    assert run.state("log").count("sudo security authorizationdb write com.apple.trust-settings.admin allow") == 2
    assert run.state("rule") == RULE_DEFAULT
    assert run.state("keychain") == run.state("trust") == ""


@needs_bash
def test_apple_stops_when_the_rule_cannot_be_written_back(tmp_path):
    # no Safari round with the rule at allow; the undo on exit writes it back
    run = run_apple(tmp_path, "--no-sim", fail={"writeback": "once"})
    assert run.proc.returncode == 1, run.proc.stdout + run.proc.stderr
    assert run.after("::error::could not write the rule com.apple.trust-settings.admin back") == "::endgroup::"
    assert "open -a Safari" not in run.state("log")
    assert "could not undo" not in run.proc.stdout
    assert run.state("rule") == RULE_DEFAULT
    assert run.state("keychain") == run.state("trust") == ""
    assert not list((tmp_path / "tmp").iterdir())


@needs_bash
def test_apple_exits_3_when_the_rule_cannot_be_written_back(tmp_path):
    run = run_apple(tmp_path, "--no-sim", fail={"writeback": "always"})
    assert run.proc.returncode == 3, run.proc.stdout + run.proc.stderr
    assert "open -a Safari" not in run.state("log")
    # the command names the saved rule in the work directory, which is kept
    work = next((tmp_path / "tmp").glob("tamamo-apple.*"))
    m = re.fullmatch(r'sudo security authorizationdb write com\.apple\.trust-settings\.admin < "(.*)/rule\.plist"',
                     run.after("::warning::could not undo: the rule com.apple.trust-settings.admin, "
                               "which may still be allow"))
    assert m and m.group(1).endswith("/" + work.name), run.proc.stdout  # Git Bash: /d/... for D:/...
    assert (work / "rule.plist").read_text(encoding="utf-8") == RULE_DEFAULT
    # the CA is gone all the same: its trust setting could be removed with the rule open
    assert run.state("keychain") == run.state("trust") == ""


@needs_bash
@pytest.mark.parametrize("fail", [{"delete": "always"}, {}], ids=["undo-fails", "undone"])
def test_apple_exit_status_after_a_signal(tmp_path, fail):
    # SIGTERM during the Safari round: 3 if something could not be undone, else the run
    # ends by the signal
    run = run_apple(tmp_path, "--no-sim", fail=fail, KILL_AT_OPEN="1")
    assert "open -a Safari" in run.state("log")
    if fail:
        assert run.proc.returncode == 3, run.proc.stdout + run.proc.stderr
        # once: the undo is not run again on exit
        assert [line for line in run.lines if line.startswith("::warning::")] == [
            f"::warning::could not undo: the CA in the System keychain (SHA-1 {TEST_CA_SHA1})"], run.proc.stdout
        assert run.state("keychain") == TEST_CA_SHA1 + "\n"
    else:
        assert run.proc.returncode == (-signal.SIGTERM if os.name == "posix" else run.proc.returncode)
        assert run.proc.returncode not in (0, 1, 3)
        assert "::warning::" not in run.proc.stdout
        assert run.state("keychain") == run.state("trust") == ""
    assert run.state("rule") == RULE_DEFAULT


@needs_bash
def test_apple_rule_allow_failure_adds_nothing_to_undo(tmp_path):
    # the CA was not added: cleanup does not look for it (here the listing would fail too)
    run = run_apple(tmp_path, "--no-sim", fail={"allow": "always", "list": "always"})
    assert run.proc.returncode == 1, run.proc.stdout + run.proc.stderr
    assert run.after("::error::could not set the rule com.apple.trust-settings.admin to allow") == "::endgroup::"
    assert "could not undo" not in run.proc.stdout
    assert "add-trusted-cert" not in run.state("log")
    assert run.state("rule") == RULE_DEFAULT


@needs_bash
@pytest.mark.parametrize("step", ["read", "allow"])
def test_apple_ca_stays_when_the_rule_cannot_be_opened_on_exit(tmp_path, step):
    # the undo reads the rule again and sets it to allow for remove-trusted-cert; if it
    # cannot, it does not try without (that would fail, or ask in a dialog): the CA and its
    # trust setting stay, and the warning gives the commands that remove them
    run = run_apple(tmp_path, "--no-sim", fail={step: "after-open"})
    assert run.proc.returncode == 3, run.proc.stdout + run.proc.stderr
    assert "open -a Safari" in run.state("log")
    assert "remove-trusted-cert" not in run.state("log")
    assert run.state("keychain") == run.state("trust") == TEST_CA_SHA1 + "\n"
    assert run.state("rule") == RULE_DEFAULT
    warning = (f"::warning::could not undo: the CA (SHA-1 {TEST_CA_SHA1}) and its trust setting, which stay in "
               "the System keychain: the rule com.apple.trust-settings.admin could not be set to allow; to remove "
               "them, run in Terminal on the Mac, where a dialog asks for an administrator's password:")
    assert [line for line in run.lines if line.startswith("::warning::")] == [warning], run.proc.stdout
    work = next((tmp_path / "tmp").glob("tamamo-apple.*"))
    m = re.fullmatch(r'sudo security remove-trusted-cert -d "(.*)/ca\.pem" && sudo security delete-certificate '
                     rf"-Z {TEST_CA_SHA1} /Library/Keychains/System\.keychain", run.after(warning))
    assert m and m.group(1).endswith("/" + work.name), run.proc.stdout  # Git Bash: /d/... for D:/...
    assert (work / "ca.pem").read_text(encoding="utf-8") == TEST_CA
    # the message names only what the kept work directory holds: no saved rule if it
    # could not be read
    kept = next(line for line in run.lines if line.startswith("kept "))
    assert ("the saved rule (rule.plist)" in kept) == (step == "allow") == (work / "rule.plist").exists(), kept
    assert "the CA (ca.pem)" in kept


# cleanup of apple_capture.sh with only the simulator left to delete, and the script's traps:
# xcrun logs its arguments, simctl delete returns $DELETE_RC, and $SEND_IN_SIM reaches the
# shell while simctl delete runs (Ctrl+C reaches simctl and the script). LEFT_BEFORE=1 is an
# undo step that failed before. $SEND is a signal during the run, $SEND_AT_EXIT one that is
# still pending when the run exits. UDID= is a simctl create that Ctrl+C interrupted: the
# simulator is looked for by name, and $LIST is what simctl list does: fail, print a list
# and fail (only pipefail sees it), get Ctrl+C, or print a list with $LISTED. NO_PIPEFAIL
# runs the probe without pipefail, to show that sim_delete sets it itself.
SIM_PROBE = r"""
set -u
[ -n "${NO_PIPEFAIL-}" ] || set -o pipefail
xcrun() {
  echo "xcrun $*" >> "$LOG"
  case $* in
    "simctl delete "*)
      [ -z "${SEND_IN_SIM-}" ] || kill -s "$SEND_IN_SIM" $$
      return "${DELETE_RC:-0}" ;;
    "simctl list devices -j")
      case ${LIST-} in
        fail) return 1 ;;
        listed-then-fail) echo '{"devices": {}}'; return 1 ;;
        ctrl-c) kill -s INT $$; return 130 ;;
        *) echo "{\"devices\": {\"iOS-18-0\": [{\"name\": \"${LISTED-}\", \"udid\": \"SIM-1\"}]}}" ;;
      esac ;;
  esac
}
python3() {  # without the \r of Python on Windows
  local o rc
  o=$("$PYTHON" "$@"); rc=$?
  o=${o//$'\r'/}
  [ -z "$o" ] || printf '%%s\n' "$o"
  return $rc
}
%s
TMP_STATE= WORK= SERVER= UDID=${UDID-SIM-1} SIM_NAME=cap-18.0-x HOSTS=0 RULE=0 CA_SHA1= KEEP=0
LEFT=${LEFT_BEFORE:-0} SIG=
%s
[ -z "${SEND-}" ] || kill -s "$SEND" $$
exit $([ -z "${SEND_AT_EXIT-}" ] || kill -s "$SEND_AT_EXIT" $$; echo 0)
"""
SIM_CALLS = ["xcrun simctl shutdown SIM-1", "xcrun simctl delete SIM-1"]
SIM_WARNING = "::warning::could not delete the simulator SIM-1 (cap-18.0-x)"


def run_sim_probe(tmp_path: Path, **env: str) -> tuple[subprocess.CompletedProcess, list[str]]:
    text = APPLE.read_text(encoding="utf-8")
    defs = "\n".join(definition(APPLE, name) for name in ("undo_failed", "rule_restore", "sim_delete", "cleanup"))
    traps = "\n".join(line for line in text.splitlines() if line.startswith(("trap cleanup EXIT", "trap 'SIG=")))
    log = tmp_path / "log"
    base = {k: v for k, v in os.environ.items() if k not in ("SEND", "SEND_IN_SIM", "SEND_AT_EXIT", "DELETE_RC",
                                                             "LEFT_BEFORE", "UDID", "LIST", "LISTED", "NO_PIPEFAIL")}
    proc = run_probe(SIM_PROBE % (defs, traps),
                     env=dict(base, LOG=log.as_posix(), PYTHON=Path(sys.executable).as_posix(), **env),
                     stdin=subprocess.DEVNULL, capture_output=True, text=True)
    return proc, log.read_text(encoding="utf-8").splitlines() if log.exists() else []


@needs_bash
def test_apple_sim_delete_failure_is_reported(tmp_path):
    proc, log = run_sim_probe(tmp_path, DELETE_RC="1")
    assert log == SIM_CALLS
    assert proc.stdout.splitlines() == [SIM_WARNING]
    assert proc.returncode == 3


@needs_bash
@pytest.mark.parametrize("send", ["", "TERM"], ids=["after-exit", "after-signal"])
@pytest.mark.parametrize("left,delete_rc", [("1", "0"), ("0", "130"), ("0", "0")],
                         ids=["undo-failed-before", "delete-stopped", "deleted"])
def test_apple_ctrl_c_while_deleting_the_simulator(tmp_path, send, left, delete_rc):
    # Ctrl+C stops simctl, and the script notes it: it still exits with 3 if something is
    # left, from an earlier step or the simulator itself, and else ends by the signal
    proc, log = run_sim_probe(tmp_path, SEND=send, SEND_IN_SIM="INT", LEFT_BEFORE=left, DELETE_RC=delete_rc)
    assert log == SIM_CALLS, proc.stdout + proc.stderr
    assert (SIM_WARNING in proc.stdout.splitlines()) == (delete_rc != "0")
    if left == "1" or delete_rc != "0":
        assert proc.returncode == 3, proc.stdout + proc.stderr
    else:
        assert proc.returncode not in (0, 1, 3)


@needs_bash
@pytest.mark.parametrize("list_,no_pipefail", [("fail", ""), ("listed-then-fail", ""), ("listed-then-fail", "1"),
                                               ("ctrl-c", "")],
                         ids=["fails", "xcrun-fails", "xcrun-fails-no-pipefail", "ctrl-c"])
def test_apple_simulator_not_listed_is_reported(tmp_path, list_, no_pipefail):
    # Ctrl+C during simctl create: the simulator has no UDID yet and is looked for by name.
    # A list that failed, or that a second Ctrl+C ended, is not one without it: it may be
    # left, trusting the capture CA, so the script says how to delete it and exits with 3
    proc, log = run_sim_probe(tmp_path, UDID="", LIST=list_, NO_PIPEFAIL=no_pipefail)
    assert log == ["xcrun simctl list devices -j"], proc.stdout + proc.stderr
    assert proc.stdout.splitlines() == [
        "::warning::could not undo: the simulator cap-18.0-x, if simctl create made it: the simulators could not "
        "be listed to look for it; to delete it, run:", "xcrun simctl delete cap-18.0-x"], proc.stderr
    assert proc.returncode == 3


@needs_bash
def test_apple_simulator_not_listed_keeps_no_work_directory(tmp_path):
    # after a simctl create that failed, in the main loop: the simulator that may be left is
    # reported, but the work directory holds nothing that deletes it and is not kept for it
    defs = "\n".join(definition(APPLE, name) for name in ("undo_failed", "sim_delete"))
    probe = (f'xcrun() {{ echo "xcrun $*" >> "$LOG"; return 1; }}\n{defs}\n'
             'UDID= SIM_NAME=cap-18.0-x KEEP=0 LEFT=0\nsim_delete\necho "KEEP=$KEEP LEFT=$LEFT"\n')
    log = tmp_path / "log"
    proc = run_probe(probe, env=dict(os.environ, LOG=log.as_posix()), stdin=subprocess.DEVNULL,
                     capture_output=True, text=True)
    assert log.read_text(encoding="utf-8").splitlines() == ["xcrun simctl list devices -j"]
    assert proc.stdout.splitlines()[-1] == "KEEP=0 LEFT=1", proc.stdout + proc.stderr


@needs_bash
@pytest.mark.parametrize("listed", ["cap-18.0-x", "cap-18.0-y"], ids=["made", "not-made"])
def test_apple_simulator_listed_by_name(tmp_path, listed):
    # the list works: the simulator is deleted if create made it, and else nothing is left
    proc, log = run_sim_probe(tmp_path, UDID="", LISTED=listed)
    assert log == ["xcrun simctl list devices -j"] + (SIM_CALLS if listed == "cap-18.0-x" else []), proc.stderr
    assert proc.stdout == ""
    assert proc.returncode == 0


@needs_bash
@pytest.mark.parametrize("left", ["1", "0"], ids=["undo-failed", "undone"])
def test_apple_signal_pending_at_exit_still_undoes(tmp_path, left):
    # a signal that is still pending when the run exits gets its trap run before the first
    # command of the EXIT trap: that trap must not end the shell before the undo
    proc, log = run_sim_probe(tmp_path, SEND_AT_EXIT="TERM", LEFT_BEFORE=left)
    assert log == SIM_CALLS, proc.stdout + proc.stderr
    if left == "1":
        assert proc.returncode == 3
    else:
        assert proc.returncode not in (0, 1, 3)


def test_apple_screenshot_only_in_ci():
    lines = [line for line in APPLE.read_text(encoding="utf-8").splitlines() if "screencapture" in line
             and not line.strip().startswith("#")]
    assert lines and all('[ -n "${CI:-}" ]' in line for line in lines)


DOCS = ROOT / "docs" / "development.md"


def docs_block(section: str, needle: str) -> str:
    """The one shell block of the docs section SECTION that contains NEEDLE, unindented."""
    text = DOCS.read_text(encoding="utf-8")
    start = text.index(f"\n### {section}\n")
    end = text.find("\n#", start + 1)
    blocks = [textwrap.dedent(body) for _, body in
              re.findall(r"^( *)```shell\n(.*?)^\1```$", text[start:end], re.S | re.M)]
    found = [block for block in blocks if needle in block]
    assert len(found) == 1, blocks
    return found[0]


# two more CAs for the stubs, made like TEST_CA (CN tamamo capture test 2, ... test 3)
TEST_CA_2 = """-----BEGIN CERTIFICATE-----
MIIBlzCCAT2gAwIBAgIUVv5KUY/P4pFyq6bt3fLVoUKWjcAwCgYIKoZIzj0EAwIw
IDEeMBwGA1UEAwwVdGFtYW1vIGNhcHR1cmUgdGVzdCAyMCAXDTI2MTIyMTIwMTYx
MFoYDzIxMjYxMTI3MjAxNjEwWjAgMR4wHAYDVQQDDBV0YW1hbW8gY2FwdHVyZSB0
ZXN0IDIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATBNXOv3w9AzcP9CwfdshIT
HSDKH9Yoeg+3WpX58A9W/w7BkFnV/lxoVUam+uOaRMmkLD2GPCVN4r2gZPYhpf2t
o1MwUTAdBgNVHQ4EFgQU/ZcbkF2hKiEl6QvbGVTRpXiKKgIwHwYDVR0jBBgwFoAU
/ZcbkF2hKiEl6QvbGVTRpXiKKgIwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQD
AgNIADBFAiAlTVzTLg4E5Q9YIcvOtbXWtYEXxb06D6yV2w0o3hz4HgIhAJX7utEF
GIb3qMKA+QnzXe5MQpqfxyGc3ZqxcomYI7jo
-----END CERTIFICATE-----
"""
TEST_CA_3 = """-----BEGIN CERTIFICATE-----
MIIBmDCCAT2gAwIBAgIUNqSvIDn3biEtOGR92mXT7LR9uPAwCgYIKoZIzj0EAwIw
IDEeMBwGA1UEAwwVdGFtYW1vIGNhcHR1cmUgdGVzdCAzMCAXDTI2MTIyMTIwMTYx
MFoYDzIxMjYxMTI3MjAxNjEwWjAgMR4wHAYDVQQDDBV0YW1hbW8gY2FwdHVyZSB0
ZXN0IDMwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQW2/O5Cf6lFybH4Ht202O1
EvtJt7UxRKhoLa2Q+SjTEHb9wp7ns9Hj34CncVp0KgGW37F1qbpWw5QfaqEPZpqt
o1MwUTAdBgNVHQ4EFgQUttpkau3mEzqOkLRcLCfm0EuAqDMwHwYDVR0jBBgwFoAU
ttpkau3mEzqOkLRcLCfm0EuAqDMwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQD
AgNJADBGAiEA4zgv8q5jD3AweGLfxOwki7MKVz8e4HRfu92gQ//DQKYCIQDWmI4e
hUyEgCAXno077v1OjEoI1TmEv4qUY5+5yhtKqA==
-----END CERTIFICATE-----
"""
# security and sudo for the docs' block that removes the CAs of 0.6.1, with the messages
# of macOS: the SHA-1 of the CAs in the System keychain in $K/keychain (each in
# $K/<SHA-1>.pem), of those with an admin trust setting in $K/trust, and $K/error-<SHA-1>
# is the error of remove-trusted-cert for that CA (a dialog cancelled, no GUI over SSH)
DOCS_CA_STUBS = r"""
sha1() { openssl x509 -in "$1" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g' | tr -d '\r'; }
security() {
  local h
  case "$1 $2" in
    "find-certificate -a") for h in $(cat "$K/keychain"); do cat "$K/$h.pem"; done ;;
    "remove-trusted-cert -d")
      h=$(sha1 "$3")
      if [ -e "$K/error-$h" ]; then
        echo "SecTrustSettingsRemoveTrustSettings: $(cat "$K/error-$h")" >&2; return 1
      elif [ ! -s "$K/trust" ]; then
        echo "SecTrustSettingsRemoveTrustSettings: No Trust Settings were found." >&2; return 1
      elif ! grep -qx "$h" "$K/trust"; then
        echo "SecTrustSettingsRemoveTrustSettings: The specified item could not be found in the keychain." >&2
        return 1
      fi
      grep -vx "$h" "$K/trust" > "$K/t"; mv "$K/t" "$K/trust" ;;
    "delete-certificate -Z")
      [ "$4" = /Library/Keychains/System.keychain ] || return 1
      h=$(printf %s "$3" | tr -d '\r')
      grep -vx "$h" "$K/keychain" > "$K/k"; mv "$K/k" "$K/keychain" ;;
    *) return 1 ;;
  esac
}
sudo() { "$@"; }
"""
CANCELLED = "The authorization was canceled by the user."
NO_GUI = "The authorization was denied since no user interaction was possible."


@needs_bash
@pytest.mark.parametrize("keychain,trust,errors,kept", [
    ("abc", "ac", {"c": CANCELLED}, "c"),  # b has no trust setting, c's removal was cancelled
    ("ab", "", {}, ""),  # no trust setting at all
    ("a", "a", {"a": NO_GUI}, "a"),
    ("", "", {}, ""),  # no CA
], ids=["mixed", "no-trust-settings", "no-gui", "no-ca"])
def test_docs_0_6_1_keeps_a_ca_whose_trust_setting_stays(tmp_path, keychain, trust, errors, kept):
    # the block of docs/development.md that removes the CAs of 0.6.1, as a user runs it: a
    # CA is deleted only if its trust setting was removed or it had none, else it is kept
    # and named, so that no trust setting is left without its CA
    block = docs_block("If you ran apple_capture.sh from tamamo 0.6.1", "delete-certificate")
    cas = {"a": TEST_CA, "b": TEST_CA_2, "c": TEST_CA_3}
    sha = {name: hashlib.sha1(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper() for name, pem in cas.items()}
    k, tmp = tmp_path / "k", tmp_path / "tmp"
    k.mkdir()
    tmp.mkdir()
    for name, pem in cas.items():
        (k / f"{sha[name]}.pem").write_text(pem, encoding="utf-8", newline="\n")
    for name, error in errors.items():
        (k / f"error-{sha[name]}").write_text(error, encoding="utf-8", newline="\n")
    for name, names in (("keychain", keychain), ("trust", trust)):
        (k / name).write_text("".join(sha[n] + "\n" for n in names), encoding="utf-8", newline="\n")
    proc = run_probe(DOCS_CA_STUBS + block, cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True,
                     text=True, env=dict(os.environ, PATH=tool_path(), K=k.as_posix(), TMPDIR=tmp.as_posix()))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.replace("\r", "").splitlines() == [
        f"kept {sha[n]}: SecTrustSettingsRemoveTrustSettings: {errors[n]}" for n in kept]
    assert (k / "keychain").read_text(encoding="utf-8").split() == [sha[n] for n in kept]
    assert (k / "trust").read_text(encoding="utf-8").split() == [sha[n] for n in trust if n in kept]
    assert not list(tmp.iterdir())  # the split certificates are removed


# security find-certificate [-a] [-Z] -c NAME KEYCHAIN for the CAs in $K/keychain: the first
# match only, or every one with -a, and with -Z its SHA-1
FIND_STUB = r"""
security() {
  local all= hash= h
  [ "$1" = find-certificate ] || return 1
  shift
  while [ "$1" != -c ]; do
    case $1 in -a) all=1 ;; -Z) hash=1 ;; *) return 1 ;; esac
    shift
  done
  [ "$2 $3" = "tamamo capture /Library/Keychains/System.keychain" ] || return 1
  for h in $(cat "$K/keychain"); do
    echo 'keychain: "/Library/Keychains/System.keychain"'
    [ -z "$hash" ] || echo "SHA-1 hash: $h"
    echo '    "labl"<blob>="tamamo capture test"'
    [ -n "$all" ] || break
  done
}
"""


@needs_bash
def test_docs_0_6_1_lists_every_kept_ca_with_its_sha1(tmp_path):
    # the command that the docs give to see the CAs that the loop kept
    text = DOCS.read_text(encoding="utf-8")
    m = re.search(r"Then `(security find-certificate [^`]*)` lists the CAs that the loop kept, each with its SHA-1",
                  text)
    assert m, "the sentence after the loop"
    kept = [hashlib.sha1(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper() for pem in (TEST_CA, TEST_CA_2)]
    (tmp_path / "keychain").write_text("".join(h + "\n" for h in kept), encoding="utf-8", newline="\n")
    proc = run_probe(FIND_STUB + m.group(1), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                     env=dict(os.environ, K=tmp_path.as_posix()))
    assert proc.returncode == 0, proc.stderr
    assert re.findall(r"^SHA-1 hash: (\S+)$", proc.stdout, re.M) == kept, proc.stdout


# a certificate whose name copies that of TEST_CA_2 and holds a command and an escape
# sequence (CN tamamo capture test 2, O $(touch pwned) ESC [2J), made like TEST_CA
TEST_CA_LOOKALIKE = """-----BEGIN CERTIFICATE-----
MIIB0TCCAXegAwIBAgIUOLYuarNIpVqSadd3uNUSfebVPMEwCgYIKoZIzj0EAwIw
PTEeMBwGA1UEAwwVdGFtYW1vIGNhcHR1cmUgdGVzdCAyMRswGQYDVQQKDBIkKHRv
dWNoIHB3bmVkKRtbMkowIBcNMjYxMjIxMjExMDAyWhgPMjEyNjExMjcyMTEwMDJa
MD0xHjAcBgNVBAMMFXRhbWFtbyBjYXB0dXJlIHRlc3QgMjEbMBkGA1UECgwSJCh0
b3VjaCBwd25lZCkbWzJKMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEoFR2NpEj
0C/Phtzv5aOh00jqJkjK6BpI4BxNrIMub8E1i/sDrVxwd+S4VgdcriHmWFovEbRC
7Wr3ukeWHn1P0KNTMFEwHQYDVR0OBBYEFHw5j0TZZmHHYnvXcuE3FpB8Y3EwMB8G
A1UdIwQYMBaAFHw5j0TZZmHHYnvXcuE3FpB8Y3EwMA8GA1UdEwEB/wQFMAMBAf8w
CgYIKoZIzj0EAwIDSAAwRQIhANgw7M9MfB+o+VZvSy8RwcMOgKg0jOhzsnXglPml
n6gIAiBbpxSE8hFbfroM5FNyoyZAWpgysCt3JESCh5DHE2w+8Q==
-----END CERTIFICATE-----
"""
# security, sudo, plutil, PlistBuddy and openssl (without the \r of Git's openssl on Windows)
# for the docs' blocks that check the administrator trust settings. trust-settings-export
# writes $K/trust.plist. find-certificate -a -Z -p prints the certificates named in
# $K/search (the search list) or, for the system roots, in $K/roots, each one $K/<name>.pem
# after its SHA-256 and SHA-1, or before them if $K/after exists. remove-trusted-cert adds
# the SHA-1 of its file to $K/removed and removes its entry from trust.plist.
# trust-settings-import replaces trust.plist with its file and writes the keys of its file
# to $K/imported, or, if $K/cancel exists, fails as a cancelled dialog does and removes it.
# add-trusted-cert writes its options and the SHA-1 of its file to $K/added. PlistBuddy
# deletes an entry, which is on one line in trust.plist. plutil -extract walks a key path
# with Python's plistlib.
DOCS_TRUST_STUBS = r"""
openssl() { command openssl "$@" | tr -d '\r'; return "${PIPESTATUS[0]}"; }
fingerprint() { openssl x509 -in "$2" -noout -fingerprint "-$1" | sed 's/.*=//; s/://g'; }
items() {
  local n
  for n in $(cat "$1"); do
    [ -e "$K/after" ] || echo "SHA-256 hash: $(fingerprint sha256 "$K/$n.pem")
SHA-1 hash: $(fingerprint sha1 "$K/$n.pem")"
    cat "$K/$n.pem"
    [ ! -e "$K/after" ] || echo "SHA-256 hash: $(fingerprint sha256 "$K/$n.pem")
SHA-1 hash: $(fingerprint sha1 "$K/$n.pem")"
  done
}
security() {
  case "$1 $2" in
    "trust-settings-export -d") cp "$K/trust.plist" "$3" ;;
    "find-certificate -a")
      if [ "$*" = "find-certificate -a -Z -p" ]; then items "$K/search"
      elif [ "$*" = "find-certificate -a -Z -p /System/Library/Keychains/SystemRootCertificates.keychain" ]; then
        items "$K/roots"
      else return 1
      fi ;;
    "add-trusted-cert -d") echo "${*:1:$#-1} $(fingerprint sha1 "${@: -1}")" >> "$K/added" ;;
    "remove-trusted-cert -d")
      local s
      s=$(fingerprint sha1 "$3") && echo "$s" >> "$K/removed" &&
        grep -v "<key>$s</key>" "$K/trust.plist" > "$K/trust.new" && mv "$K/trust.new" "$K/trust.plist" ;;
    "trust-settings-import -d")
      if [ -e "$K/cancel" ]; then
        rm "$K/cancel"
        echo "SecTrustSettingsImportExternalRepresentation: The authorization was canceled by the user." >&2
        return 1
      fi
      sed -nE 's#^\t\t<key>([0-9A-Za-z]+)</key>.*#\1#p' "$3" > "$K/imported"
      cp "$3" "$K/trust.plist" ;;
    *) return 1 ;;
  esac
}
sudo() { "$@"; }
plutil() {
  case "$1" in
    -convert) [ "$1 $2 $3 $4" = "-convert xml1 -o -" ] && cat "$5" ;;
    -extract) [ "$3 $4 $5" = "xml1 -o -" ] && "$PYTHON" -c '
import plistlib, sys
v = plistlib.load(open(sys.argv[2], "rb"))
for k in sys.argv[1].split("."):
    try:
        v = v[int(k)] if isinstance(v, list) else v[k]
    except (KeyError, IndexError, ValueError, TypeError):
        sys.exit("No value at that key path or invalid key path: " + sys.argv[1])
sys.stdout.buffer.write(plistlib.dumps(v, fmt=plistlib.FMT_XML))
' "$2" "$6" ;;
    *) return 1 ;;
  esac
}
PlistBuddy() {
  local h=${2#Delete :trustList:}
  grep -q "<key>$h</key>" "$3" || { echo "Delete: Entry, \":trustList:$h\", Does Not Exist" >&2; return 1; }
  grep -v "<key>$h</key>" "$3" > "$3.new" && mv "$3.new" "$3"
}
"""
NOT_A_KEY = "0123456789ABCDEF0123456789ABCDEF01234567"
# the trust settings of each certificate in trust.plist, and what the list says of them.
# a: none, which trusts it as a root; b: two that deny it, one for a policy whose string
# looks like a result; c: one that trusts it; d: an entry without trustSettings.
DOCS_TRUST_SETTINGS = {
    "a": "<key>trustSettings</key><array/>",
    "b": "<key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>3</integer></dict>"
         "<dict><key>kSecTrustSettingsPolicyString</key><string>&lt;integer&gt;1&lt;/integer&gt;</string>"
         "<key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>",
    "c": "<key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>2</integer></dict></array>",
    "d": "",
}
DOCS_TRUST_VERDICTS = {"a": "  may add trust", "b": "  adds no trust", "c": "  may add trust",
                       "d": "  may add trust"}
VERDICTS = ("  may add trust", "  adds no trust")


def docs_trust_blocks() -> tuple[str, str, str, str]:
    """The docs' blocks that list the administrator trust settings, remove one by its
    SHA-1 (h='<SHA-1>' first), remove one in no keychain by exporting, deleting and
    importing, with the stubs' PlistBuddy, and set Never Trust again."""
    section = "If you ran apple_capture.sh from tamamo 0.6.1"
    return tuple(docs_block(section, needle).replace("/usr/libexec/PlistBuddy", "PlistBuddy")
                 for needle in ("cert() {", "remove-trusted-cert -d \"$t/unknown.pem\"", "trust-settings-import", "-r deny"))


def docs_trust_setup(tmp_path: Path, after: bool = False) -> tuple[Path, Path, dict[str, str], dict[str, str]]:
    """$K for DOCS_TRUST_STUBS and $TMPDIR, the PEMs and their SHA-1s.
    a: a system root; b: TEST_CA_2, in two keychains; c: a lookalike of b, listed first;
    d: a trust setting whose certificate is in no keychain"""
    pems = {"a": TEST_CA, "b": TEST_CA_2, "c": TEST_CA_LOOKALIKE, "d": TEST_CA_3}
    sha = {name: hashlib.sha1(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper() for name, pem in pems.items()}
    sha["absent"] = "F" * 40
    k, tmp = tmp_path / "k", tmp_path / "tmp"
    k.mkdir()
    tmp.mkdir()
    for name, pem in pems.items():
        (k / f"{name}.pem").write_text(pem, encoding="utf-8", newline="\n")
    for name, text in (("search", "c b b\n"), ("roots", "a\n")):
        (k / name).write_text(text, encoding="utf-8", newline="\n")
    if after:
        (k / "after").write_text("", encoding="utf-8")
    entries = "".join(docs_trust_entry(sha[n], DOCS_TRUST_SETTINGS[n]) for n in "abcd")
    docs_trust_write(k, entries)
    return k, tmp, pems, sha


def docs_trust_entry(name: str, settings: str) -> str:
    """An entry of trust.plist, on one line. A key below it that looks like a SHA-1 is not
    an entry, nor is a string that looks like a key."""
    return (f"\t\t<key>{name}</key><dict><key>issuer</key><dict><key>{NOT_A_KEY}</key><string>x</string></dict>"
            f"<key>note</key><string>&lt;key&gt;{NOT_A_KEY}&lt;/key&gt;</string>{settings}</dict>\n")


def docs_trust_write(k: Path, entries: str) -> None:
    (k / "trust.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n\t<key>trustList</key>\n\t<dict>\n'
        f"{entries}\t</dict>\n\t<key>trustVersion</key>\n\t<integer>1</integer>\n</dict>\n</plist>\n",
        encoding="utf-8", newline="\n")


def run_docs_trust(probe: str, tmp_path: Path, k: Path, tmp: Path) -> subprocess.CompletedProcess:
    return run_probe(DOCS_TRUST_STUBS + probe, cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True,
                     text=True, env=dict(os.environ, PATH=tool_path(), K=k.as_posix(), TMPDIR=tmp.as_posix(),
                                         PYTHON=Path(sys.executable).as_posix()))


def trust_keys(k: Path) -> list[str]:
    """The names of the entries in trust.plist, directly under trustList."""
    return re.findall(r"^\t\t<key>([0-9A-Za-z]+)</key>", (k / "trust.plist").read_text(encoding="utf-8"), re.M)


@needs_bash
@pytest.mark.parametrize("chosen,after", [
    ("a", False), ("b", False), ("c", False), ("c", True), ("d", False), ("absent", False),
], ids=["system-root", "twice-in-keychains", "lookalike", "lookalike-hash-after-pem", "in-no-keychain",
        "not-in-the-settings"])
def test_docs_0_6_1_trust_settings_are_removed_by_sha1(tmp_path, chosen, after):
    # the blocks of docs/development.md that list the administrator trust settings and
    # remove one, as a user runs them: only the certificate with the SHA-1 that the user
    # copied loses its trust setting, a name never reaches the shell, and a certificate in
    # no keychain is removed from the exported settings, which are imported again.
    listing, remove, reimport, _ = docs_trust_blocks()
    k, tmp, pems, sha = docs_trust_setup(tmp_path, after)
    found = chosen in "abc" and not after
    assert remove.startswith("h='<SHA-1>'\n"), remove
    proc = run_docs_trust(listing + remove.replace("<SHA-1>", sha[chosen], 1) + ("" if found else reimport),
                          tmp_path, k, tmp)
    lines = proc.stdout.splitlines()
    # the list: each SHA-1, sorted as plutil writes the keys of a dictionary, below it the
    # names of its certificate, escaped, whether it is a system root, and whether the
    # entry may add trust
    assert [line for line in lines if re.fullmatch("[0-9A-F]{40}", line)] == sorted(sha[n] for n in "abcd"), \
        proc.stdout
    if not after:  # (with the SHA-1 after the PEM, the names below are of the wrong certificates)
        below = {n: lines[lines.index(sha[n]) + 1:lines.index(sha[n]) + 3] for n in "abc"}
        assert "tamamo capture test," not in below["a"][0] and "tamamo capture test" in below["a"][0]
        assert "tamamo capture test 2" in below["b"][0] and "tamamo capture test 2" in below["c"][0], below
        assert below["c"][0].endswith("$(touch pwned)\\1B[2J"), below  # ESC as \1B
    assert "\x1b" not in proc.stdout
    assert lines[lines.index(sha["d"]) + 1] == "  in no keychain"
    for n in "abcd":
        entry = lines[lines.index(sha[n]):]
        entry = entry[:next(i for i, line in enumerate(entry) if line in VERDICTS) + 1]
        assert entry[-1] == DOCS_TRUST_VERDICTS[n], proc.stdout + proc.stderr
        assert ("  a system root" in entry) == (n == "a"), entry
    assert not list(tmp_path.rglob("pwned"))
    # the removal: by the SHA-1 only, never of another certificate
    removed = k / "removed"
    assert (removed.read_text(encoding="utf-8").split() if removed.exists() else []) == (
        [sha[chosen]] if found else []), proc.stdout + proc.stderr
    if found:
        assert next(tmp.glob("*/unknown.pem")).read_text(encoding="utf-8") == pems[chosen]
        assert "no certificate" not in proc.stdout
    else:
        assert f"no certificate with the SHA-1 {sha[chosen]} in the keychains" in lines
    imported = k / "imported"
    if chosen == "absent":  # not in the file: nothing is imported
        assert not imported.exists()
        assert f'Delete: Entry, ":trustList:{sha[chosen]}", Does Not Exist' in proc.stderr
    elif not found:
        assert sorted(imported.read_text(encoding="utf-8").split()) == sorted(sha[n] for n in "abcd" if n != chosen)
    else:
        assert not imported.exists()
    assert sorted(trust_keys(k)) == sorted(sha[n] for n in "abcd" if n != chosen)
    assert proc.returncode == (1 if chosen == "absent" else 0), proc.stdout + proc.stderr


@needs_bash
def test_docs_0_6_1_cert_compares_sha1_as_text(tmp_path):
    # two SHA-1s of digits only that awk would compare as numbers, and equal as doubles; a
    # SHA-1 in small letters, which is not the one in capitals; lines that only contain a
    # PEM marker neither start nor end it
    cert = re.search(r"^cert\(\) \{.*?^\}\n", docs_trust_blocks()[0], re.S | re.M).group(0)
    begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    pem = [f"not the {begin} line", f"not the {end} line", begin, f"not the {end} line", end]
    stream = [f"SHA-1 hash: {'1' * 39}2", *pem, f"SHA-1 hash: {'AB' * 20}", begin, "second", end]
    probe = ("security() { [ \"$*\" = 'find-certificate -a -Z -p' ] || return 0\n  printf '%s\\n' " +
             " ".join(f"'{line}'" for line in stream) + "; }\n" + cert +
             f'cert {"1" * 40}; echo "[1]"\ncert {"1" * 39}2; echo "[2]"\ncert {"ab" * 20}; echo "[3]"\n'
             f'cert {"AB" * 20}\n')
    proc = run_probe(probe, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    assert proc.stdout.splitlines() == ["[1]", *pem[2:], "[2]", "[3]", begin, "second", end], \
        proc.stdout + proc.stderr


# entries of trust.plist that are in no keychain, and what the list says of each
ARRAY = "<key>trustSettings</key><array>{}</array>"
RESULT = "<dict><key>kSecTrustSettingsResult</key><integer>{}</integer>{}</dict>"
DOCS_TRUST_CASES = [
    ("<key>trustSettings</key><array/>", "may add trust"),  # no settings: trusted as a root
    ("", "may add trust"),  # no trustSettings
    ("<key>trustSettings</key><dict><key>0</key>" + RESULT.format(3, "") + "</dict>", "may add trust"),  # no array
    (ARRAY.format(RESULT.format(3, "")), "adds no trust"),
    (ARRAY.format(RESULT.format(3, "") + RESULT.format(
        3, "<key>kSecTrustSettingsPolicyString</key><string>example.test</string>")), "adds no trust"),
    (ARRAY.format(RESULT.format(4, "")), "adds no trust"),  # leaves the decision to macOS
    (ARRAY.format(RESULT.format(3, "") + RESULT.format(4, "")), "adds no trust"),
    (ARRAY.format(RESULT.format(3, "") + "<dict/>"), "may add trust"),  # a setting without a result
    (ARRAY.format(RESULT.format(3, "<key>kSecTrustSettingsAllowedError</key><integer>-2147408896</integer>")),
     "may add trust"),
    (ARRAY.format(RESULT.format(4, "<key>kSecTrustSettingsAllowedError</key><integer>-2147408896</integer>")),
     "may add trust"),
    (ARRAY.format(RESULT.format(1, "")), "may add trust"),
    (ARRAY.format(RESULT.format(2, "")), "may add trust"),
    (ARRAY.format(RESULT.format(0, "")), "may add trust"),
    (ARRAY.format(RESULT.format(34, "")), "may add trust"),
    # a result that is not an integer, or an integer below it
    (ARRAY.format("<dict><key>kSecTrustSettingsResult</key><string>3</string></dict>"), "may add trust"),
    (ARRAY.format("<dict><key>kSecTrustSettingsResult</key><dict><key>x</key><integer>3</integer></dict></dict>"),
     "may add trust"),
    (ARRAY.format("<dict><key>kSecTrustSettingsResult</key><array><integer>3</integer></array></dict>"),
     "may add trust"),
    (ARRAY.format("<integer>3</integer>"), "may add trust"),  # a setting that is no dictionary
]


@needs_bash
def test_docs_0_6_1_list_says_adds_no_trust_for_denies_only(tmp_path):
    # an entry adds no trust if every setting denies or leaves the decision to macOS and
    # allows no error; anything else, or anything that cannot be read, may add trust. A
    # name that is not a SHA-1 in capitals is listed too.
    listing = docs_trust_blocks()[0]
    k, tmp, _, _ = docs_trust_setup(tmp_path)
    for name in ("search", "roots"):  # no certificates: every entry is in no keychain
        (k / name).write_text("", encoding="utf-8")
    names = [f"{i + 1:040X}" for i in range(len(DOCS_TRUST_CASES))]
    others = ["kSecTrustRecordDefaultRootCert", "ab" * 20]
    docs_trust_write(k, "".join(docs_trust_entry(name, settings) for name, (settings, _) in
                                zip(names, DOCS_TRUST_CASES)) +
                     docs_trust_entry(others[0], ARRAY.format(RESULT.format(3, ""))) +
                     docs_trust_entry(others[1], "<key>trustSettings</key><array/>"))
    proc = run_docs_trust(listing, tmp_path, k, tmp)
    expected = [line for name, (_, verdict) in zip(names, DOCS_TRUST_CASES)
                for line in (name, "  in no keychain", f"  {verdict}")] + \
        [others[1], "  not a SHA-1", "  may add trust", others[0], "  not a SHA-1", "  adds no trust"]  # sorted
    assert proc.stdout.splitlines() == expected, proc.stdout + proc.stderr


@needs_bash
@pytest.mark.parametrize("unset", ["h", "t"])
def test_docs_0_6_1_import_needs_t_and_h(tmp_path, unset):
    # in a new Terminal window t and h are empty: the block exports and imports nothing,
    # and PlistBuddy never gets an empty name
    listing, _, reimport, _ = docs_trust_blocks()
    k, tmp, _, _ = docs_trust_setup(tmp_path)
    before = (k / "trust.plist").read_text(encoding="utf-8")
    proc = run_docs_trust(f"{listing}unset {unset}\n{reimport}", tmp_path, k, tmp)
    assert ("set h first" if unset == "h" else "run the first block first") in proc.stderr, proc.stderr
    assert "Delete" not in proc.stderr
    assert not (k / "imported").exists()
    assert (k / "trust.plist").read_text(encoding="utf-8") == before
    assert proc.returncode != 0


@needs_bash
@pytest.mark.parametrize("case", ["after-a-removal", "after-a-cancel"])
def test_docs_0_6_1_import_starts_from_the_current_settings(tmp_path, case):
    # the import replaces every administrator trust setting with those in its file: a file
    # exported before b's setting was removed would bring it back, and one that a cancelled
    # import left without d's entry would not import again
    listing, remove, reimport, _ = docs_trust_blocks()
    k, tmp, _, sha = docs_trust_setup(tmp_path)
    if case == "after-a-removal":
        probe = listing + remove.replace("<SHA-1>", sha["b"], 1) + remove.replace("<SHA-1>", sha["d"], 1) + reimport
    else:
        (k / "cancel").write_text("", encoding="utf-8")
        probe = listing + remove.replace("<SHA-1>", sha["d"], 1) + reimport + reimport
    proc = run_docs_trust(probe, tmp_path, k, tmp)
    left = [n for n in "abcd" if n != "d" and (n != "b" or case != "after-a-removal")]
    assert trust_keys(k) == [sha[n] for n in left], proc.stdout + proc.stderr
    assert (k / "imported").read_text(encoding="utf-8").split() == [sha[n] for n in left]
    assert not (k / "cancel").exists()
    assert proc.returncode == 0, proc.stdout + proc.stderr



@needs_bash
def test_docs_0_6_1_lowercase_copy_is_removed_by_name(tmp_path):
    # a name in small letters is never the SHA-1 of a certificate, even of one in the
    # keychains: the block that removes by SHA-1 finds no certificate and removes nothing,
    # so a copy of b's name cannot take b's own setting with it, and the block that
    # removes by name removes only the copy
    listing, remove, reimport, _ = docs_trust_blocks()
    k, tmp, _, sha = docs_trust_setup(tmp_path)
    copy = sha["b"].lower()
    entries = "".join(docs_trust_entry(sha[n], DOCS_TRUST_SETTINGS[n]) for n in "abcd")
    docs_trust_write(k, entries + docs_trust_entry(copy, "<key>trustSettings</key><array/>"))
    proc = run_docs_trust(listing + remove.replace("<SHA-1>", copy, 1) + reimport, tmp_path, k, tmp)
    lines = proc.stdout.splitlines()
    assert lines[lines.index(copy):lines.index(copy) + 3] == [copy, "  not a SHA-1", "  may add trust"], proc.stdout
    assert f"no certificate with the SHA-1 {copy} in the keychains" in lines
    assert not (k / "removed").exists()
    assert sorted(trust_keys(k)) == sorted(sha[n] for n in "abcd"), proc.stdout + proc.stderr
    assert proc.returncode == 0, proc.stdout + proc.stderr


@needs_bash
def test_docs_0_6_1_remove_needs_t(tmp_path):
    # in a new Terminal window t is empty: the block that removes by SHA-1 writes no file
    # and removes nothing
    listing, remove, _, _ = docs_trust_blocks()
    k, tmp, _, sha = docs_trust_setup(tmp_path)
    proc = run_docs_trust(f"{listing}unset t\n" + remove.replace("<SHA-1>", sha["b"], 1), tmp_path, k, tmp)
    assert "run the first block first" in proc.stderr, proc.stderr
    assert "no certificate" not in proc.stdout
    assert not (k / "removed").exists()
    assert proc.returncode != 0

@needs_bash
@pytest.mark.parametrize("case", ["removed", "not-found", "no-t", "no-h"])
def test_docs_0_6_1_never_trust_again(tmp_path, case):
    # right after the block that removes by SHA-1, the block that sets Never Trust again
    # passes the same file, and only if it has that SHA-1; in a new window it stops
    listing, remove, _, deny = docs_trust_blocks()
    k, tmp, _, sha = docs_trust_setup(tmp_path)
    chosen = "absent" if case == "not-found" else "b"
    probe = listing + remove.replace("<SHA-1>", sha[chosen], 1)
    probe += {"no-t": "unset t\n", "no-h": "unset h\n"}.get(case, "") + deny
    proc = run_docs_trust(probe, tmp_path, k, tmp)
    added = k / "added"
    if case == "removed":
        assert added.read_text(encoding="utf-8").splitlines() == [
            f"add-trusted-cert -d -r deny -k /Library/Keychains/System.keychain {sha['b']}"], proc.stderr
        assert proc.returncode == 0, proc.stdout + proc.stderr
    else:
        assert not added.exists(), proc.stdout + proc.stderr
        message = {"not-found": f"no certificate with the SHA-1 {sha['absent']} in ", "no-t": "run the first block first",
                   "no-h": "set h first"}[case]
        assert message in proc.stdout + proc.stderr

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


# cleanup with every undo step due, as the EXIT trap of the script with its signal traps,
# adb and timeout stubbed: they log their arguments; adb fails if its arguments hold
# $FAIL, timeout returns $TIMEOUT_RC (124: given up), and $SEND is a signal the probe
# sends itself before it exits
ADB_PROBE = r"""
set -uo pipefail
adb() {
  echo "adb $*" >> "$LOG"
  case "$*" in *"${FAIL:-no such step}"*) return 1 ;; esac
}
fake_timeout() { echo "timeout $*" >> "$LOG"; return "${TIMEOUT_RC:-0}"; }
%s
TOUCHED=1 GRANTED=" a b" STAYON=1 HASH=h UNINSTALL=1 UNROOT=1 SERVER= STATE= WORK= LEFT=0 SIG=
DEV=/data/local/tmp SNAP_PKG=org.chromium.chrome ANDROID_SERIAL=emulator-5554
trap cleanup EXIT
%s
[ -z "${SEND-}" ] || kill -s "$SEND" $$
exit $([ -z "${SEND_AT_EXIT-}" ] || kill -s "$SEND_AT_EXIT" $$; echo 0)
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


def run_adb_probe(tmp_path: Path, timeout: str = "", **env: str) -> tuple[subprocess.CompletedProcess, list[str]]:
    text = ANDROID.read_text(encoding="utf-8")
    defs = "\n".join([next(line for line in text.splitlines() if line.startswith("ADB=")),
                      definition(ANDROID, "dsh"), definition(ANDROID, "undo_failed"),
                      definition(ANDROID, "cleanup")])
    traps = "\n".join(line for line in text.splitlines() if line.startswith("trap 'SIG="))
    log = tmp_path / "log"
    base = {k: v for k, v in os.environ.items() if k not in ("FAIL", "TIMEOUT_RC", "SEND", "SEND_AT_EXIT")}
    proc = run_probe(ADB_PROBE % (defs, traps), env=dict(base, LOG=log.as_posix(), TIMEOUT=timeout, **env),
                     stdin=subprocess.DEVNULL, capture_output=True, text=True)
    return proc, log.read_text(encoding="utf-8").splitlines() if log.exists() else []


@needs_bash
@pytest.mark.parametrize("timeout", ["fake_timeout", ""], ids=["timeout", "no-timeout"])
def test_android_cleanup_runs_adb_through_timeout(tmp_path, timeout):
    # Ctrl+C is ignored during the undo: with timeout, an emulator that stopped answering
    # holds every adb command for 30 seconds at most (then TERM, and KILL 5 s later)
    proc, log = run_adb_probe(tmp_path, timeout)
    prefix = "timeout -k 5 30 adb " if timeout else "adb "
    assert log == [prefix + step for step in UNDO_ADB]
    assert proc.returncode == 0 and "::warning::" not in proc.stdout, proc.stdout + proc.stderr


UNDONE_BY_HAND = "::warning::could not undo on emulator-5554: {}; to undo it by hand, run: {}"
A = "adb -s emulator-5554"
UNDO_WARNINGS = {
    "clear-debug-app": ("the debug app, which reads /data/local/tmp/chrome-command-line",
                        f"{A} shell am clear-debug-app"),
    "revoke a ": ("the notification permission of a", f"{A} shell pm revoke a android.permission.POST_NOTIFICATIONS"),
    "stay_on_while": ("the stay-awake setting", f"{A} shell settings put global stay_on_while_plugged_in 1"),
    "chrome-command-line": ("Chrome's command line and the files in /data/local/tmp",
                            f"{A} shell rm -f /data/local/tmp/chrome-command-line /data/local/tmp/tamamo-ca.pem "
                            "/data/local/tmp/okcap.jar"),
    "cacerts-added": ("the user CA /data/misc/user/0/cacerts-added/h.0, which the emulator trusts",
                      f"{A} root; {A} shell rm -f /data/misc/user/0/cacerts-added/h.0; {A} unroot"),
    "uninstall": ("the Chromium snapshot org.chromium.chrome, installed with every runtime permission (-g)",
                  f"{A} uninstall org.chromium.chrome"),
    "unroot": ("adb root: adbd may still run as root", f"{A} unroot"),
}


@needs_bash
@pytest.mark.parametrize("step", list(UNDO_WARNINGS))
def test_android_undo_failure_is_reported(tmp_path, step):
    # the step that failed is named, with how to undo it by hand; the other steps still run,
    # and the script ends with 3
    proc, log = run_adb_probe(tmp_path, FAIL=step)
    assert log == ["adb " + s for s in UNDO_ADB]
    warnings = [line for line in proc.stdout.splitlines() if line.startswith("::warning::")]
    assert warnings == [UNDONE_BY_HAND.format(*UNDO_WARNINGS[step])], proc.stdout + proc.stderr
    assert proc.returncode == 3


@needs_bash
def test_android_undo_given_up_is_reported(tmp_path):
    # timeout ended every adb command (124, through pipefail in dsh): every step is named
    proc, log = run_adb_probe(tmp_path, "fake_timeout", TIMEOUT_RC="124")
    assert len(log) == len(UNDO_ADB)
    warnings = [line for line in proc.stdout.splitlines() if line.startswith("::warning::")]
    expected = {UNDONE_BY_HAND.format(*w) for w in UNDO_WARNINGS.values()}
    expected.add(UNDONE_BY_HAND.format("the notification permission of b",
                                       f"{A} shell pm revoke b android.permission.POST_NOTIFICATIONS"))
    assert set(warnings) == expected and len(warnings) == len(expected), proc.stdout
    assert proc.returncode == 3


@needs_bash
@pytest.mark.parametrize("fail", ["uninstall", ""], ids=["undo-fails", "undone"])
def test_android_exit_status_after_a_signal(tmp_path, fail):
    # an exit in the EXIT trap would not count after a signal: the signal traps make it count
    proc, log = run_adb_probe(tmp_path, FAIL=fail or "no such step", SEND="TERM")
    assert log == ["adb " + s for s in UNDO_ADB]  # once, not again on exit
    if fail:
        assert proc.returncode == 3, proc.stdout + proc.stderr
    else:
        assert proc.returncode == (-signal.SIGTERM if os.name == "posix" else proc.returncode)
        assert proc.returncode not in (0, 1, 3)


@needs_bash
@pytest.mark.parametrize("fail", ["uninstall", ""], ids=["undo-fails", "undone"])
def test_android_signal_pending_at_exit_still_undoes(tmp_path, fail):
    # a signal that is still pending when the run exits gets its trap run before the first
    # command of the EXIT trap: that trap must not end the shell before the undo
    proc, log = run_adb_probe(tmp_path, FAIL=fail or "no such step", SEND_AT_EXIT="TERM")
    assert log == ["adb " + s for s in UNDO_ADB], proc.stdout + proc.stderr
    if fail:
        assert proc.returncode == 3
    else:
        assert proc.returncode not in (0, 1, 3)


# the user CA step of android_capture.sh, then cleanup: adb logs its arguments, `adb shell
# id -u` prints $DEVICE_UID, and a command on /data/misc/user/0/cacerts-added fails
# without root
USER_CA_PROBE = r"""
set -uo pipefail
adb() {
  echo "adb $*" >> "$LOG"
  case $* in
    "shell id -u") echo "$DEVICE_UID" ;;
    *cacerts-added*) [ "$DEVICE_UID" = 0 ] ;;
  esac
}
openssl() { echo 1a2b3c4d; }
%s
TOUCHED=1 GRANTED= STAYON= HASH= UNINSTALL=0 UNROOT=0 SERVER= STATE= WORK= LEFT=0 SIG= TIMEOUT=
DEV=/data/local/tmp SNAP_PKG=org.chromium.chrome ANDROID_SERIAL=emulator-5554
trap cleanup EXIT
%s
"""


@needs_bash
@pytest.mark.parametrize("uid", ["0", "2000"], ids=["root", "no-root"])
def test_android_user_ca_only_with_root(tmp_path, uid):
    # adb root failed: no user CA is installed, and cleanup has none to remove, which would
    # fail without root and end the run with 3
    lines = ANDROID.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith('adb push "$STATE/ca.pem"'))
    end = next(i for i in range(start, len(lines)) if lines[i] == "fi")
    defs = "\n".join([next(line for line in lines if line.startswith("ADB=")),
                      *(definition(ANDROID, name) for name in ("dsh", "undo_failed", "cleanup"))])
    log = tmp_path / "log"
    proc = run_probe(USER_CA_PROBE % (defs, "\n".join(lines[start:end + 1])),
                     env=dict(os.environ, LOG=log.as_posix(), DEVICE_UID=uid),
                     stdin=subprocess.DEVNULL, capture_output=True, text=True)
    calls = log.read_text(encoding="utf-8")
    if uid == "0":
        assert "cp /data/local/tmp/tamamo-ca.pem /data/misc/user/0/cacerts-added/1a2b3c4d.0 &&" in calls
        assert "adb shell rm -f /data/misc/user/0/cacerts-added/1a2b3c4d.0\n" in calls
    else:
        assert "cacerts-added" not in calls
    assert proc.stdout == "" and proc.returncode == 0, proc.stdout + proc.stderr


# stdin from /dev/null for every adb command: timeout runs adb in a process group of its
# own, where reading the terminal stops it, and adb shell would take what is piped in. The
# adb stub copies its stdin to $LOG.stdin; the probe's stdin carries a marker.
STDIN_PROBE = r"""
set -uo pipefail
adb() { echo "adb $*" >> "$LOG"; cat >> "$LOG.stdin"; }
fake_timeout() {  # runs the command after its options and its duration
  echo "timeout $*" >> "$LOG"
  while :; do case $1 in -k) shift 2 ;; -*) shift ;; *) break ;; esac; done
  shift; "$@"
}
mark() { :; }
%s
TOUCHED=1 GRANTED= STAYON= HASH= UNINSTALL=1 UNROOT=1 SERVER= STATE= WORK= LEFT=0 SIG= TIMEOUT=fake_timeout
DEV=/data/local/tmp SNAP_PKG=org.chromium.chrome ANDROID_SERIAL=emulator-5554 SDK=36 BASE=https://h:8443 OUT=$1
ADB=(adb)
case $2 in
  dsh) dsh getprop ro.build.version.sdk ;;
  cleanup) cleanup ;;
  client) client okhttp ;;
esac
"""


@needs_bash
@pytest.mark.parametrize("what,called", [
    ("dsh", "adb shell getprop ro.build.version.sdk"),
    ("cleanup", "timeout -k 5 30 adb unroot"),
    ("client", "timeout --foreground 180 adb shell CLASSPATH="),
])
def test_android_adb_does_not_read_stdin(tmp_path, what, called):
    defs = "\n".join(definition(ANDROID, name) for name in ("dsh", "undo_failed", "cleanup", "client"))
    log = tmp_path / "log"
    proc = run_probe(STDIN_PROBE % defs, tmp_path.as_posix(), what, input="MARKER\n" * 1000,
                     env=dict(os.environ, LOG=log.as_posix()), capture_output=True, text=True)
    calls = log.read_text(encoding="utf-8")
    assert called in calls, calls + proc.stderr
    if what == "cleanup":
        assert "adb uninstall org.chromium.chrome" in calls and "adb unroot" in calls
    stdin = tmp_path / "log.stdin"
    assert "MARKER" not in (stdin.read_text(encoding="utf-8") if stdin.exists() else "")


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


# GitHub takes the owner and the name of an action in any letter case
CHECKOUT = re.compile(r"[\"']?actions/checkout@", re.I)
CHECKOUT_USES = re.compile(r"^[^#\n]*\buses:\s*[\"']?actions/checkout@", re.I | re.M)


def checkouts_keeping_credentials(text: str) -> tuple[int, list[int]]:
    """The steps of a workflow that use actions/checkout, read by indentation (CI has no
    PyYAML): how many there are, and the lines of those whose `with:` lacks
    `persist-credentials: false`."""
    lines = [re.sub(r"(?:^|\s)#.*", "", line).rstrip() for line in text.splitlines()]
    count, keeping = 0, []
    for i, line in enumerate(lines):
        col, key = _key(line)
        if key != "uses" or not CHECKOUT.match(line[col + len("uses:"):].strip()):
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
        assert count == len(CHECKOUT_USES.findall(text)), path.name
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


@pytest.mark.parametrize("step,ok", [
    ("- uses: Actions/Checkout@v7\n", False),
    ("- uses: ACTIONS/checkout@v7\n  with:\n    persist-credentials: false\n", True),
], ids=["kept", "set"])
def test_checkout_check_ignores_letter_case(step, ok):
    # both counts see it: the steps read and the lines with uses
    text = "jobs:\n  a:\n    steps:\n" + textwrap.indent(step, "      ")
    count, keeping = checkouts_keeping_credentials(text)
    assert count == len(CHECKOUT_USES.findall(text)) == 1
    assert (not keeping) == ok
