"""The capture tooling: the state directory of scripts/device_capture.py, which holds the
capture CA's key, and what scripts/apple_capture.sh and scripts/android_capture.sh do
before they touch the machine, and how they undo their changes."""
from __future__ import annotations

import hashlib
import os
import plistlib
import re
import shutil
import signal
import ssl
import subprocess
import sys
import textwrap
import time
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
    assert body[1:3] == ["trap : QUIT", "trap - EXIT"]
    assert first("kill \"$SERVER\"") == 3
    sim = first("sim_delete")
    # after it, only the exit status: 3 if something could not be undone
    assert body[sim + 1:] == ['[ "$LEFT" = 0 ] || exit 3', '[ -z "$SIG" ] || { trap - "$SIG"; kill -s "$SIG" $$; }']
    assert not any("simctl" in line for line in body)  # only through sim_delete
    # Ctrl+C reaches the undo again only for the simulator, after everything else, and is
    # noted for the exit status
    noted = "trap 'SIG=INT' INT; trap 'SIG=TERM' TERM; trap 'SIG=HUP' HUP"
    # Ctrl+\: a trap, not '', which the command that the undo waits for would inherit
    assert [line for line in body if line.startswith("trap ")] == [body[0], "trap : QUIT", "trap - EXIT", noted]
    reset = body.index(noted)
    assert reset == sim - 1
    for step in ("ca_remove", "/etc/hosts", 'rm -rf "$TMP_STATE"', 'rm -rf "$WORK"'):
        assert first(step) < reset, step


def test_apple_does_not_change_the_rule():
    # allow would let any process change the admin trust settings without a password, and
    # macOS 15 and later refuse the write, also to root
    assert "authorizationdb write" not in APPLE.read_text(encoding="utf-8")


RULE_DEFAULT = ("<dict>\n\t<key>class</key>\n\t<string>rule</string>\n\t<key>rule</key>\n\t<array>\n"
                "\t\t<string>entitled</string>\n\t\t<string>authenticate-admin</string>\n\t</array>\n</dict>\n")
RULE_ALLOW = RULE_DEFAULT.replace("\t\t<string>entitled</string>\n", "").replace("authenticate-admin", "allow")
RULE_WARNING = "::warning::the rule com.apple.trust-settings.admin is allow "


# The whole of apple_capture.sh, with every command that would touch the Mac stubbed by an
# exported function, and /etc/hosts replaced by hosts.test in the copy that runs. The
# state is in files in $M: the rule, the SHA-1 of the certificates in the System keychain
# and of those with a trust setting, and a log of the calls. $M/fail-STEP makes a step
# fail: add and remove (the dialog of add-trusted-cert or remove-trusted-cert is
# cancelled), wait (nobody answers the dialog of add-trusted-cert: only the alarm of perl
# ends it), term (SIGTERM during that dialog), dies and quits (Ctrl+C and Ctrl+\ there that
# end only sudo and security: the script gets no signal), sudo (sudo refuses remove-trusted-cert), quit
# (Ctrl+\ at the dialog of remove-trusted-cert), read (authorizationdb), list
# (find-certificate), empty (it lists nothing), delete (delete-certificate). As in macOS,
# the certificate is in the keychain before the dialog of add-trusted-cert, and
# remove-trusted-cert shows none if there is no trust setting to remove. KILL_AT_OPEN is a
# signal that the run gets when it opens Safari.
APPLE_STUBS = r"""
log() { echo "$*" >> "$M/log"; }
fails() { [ -e "$M/fail-$1" ]; }
cancelled() { echo "$1: The authorization was canceled by the user." >&2; }
sha1() { openssl x509 -in "$1" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g' | tr a-f A-F; }
security() {
  log "security $*"
  local h
  case "$1 $2" in
    "authorizationdb read") fails read && return 1; cat "$M/rule" ;;
    "find-certificate -a") fails list && return 1; fails empty && return 0; sed 's/^/SHA-1 hash: /' "$M/keychain" ;;
    "add-trusted-cert -d")
      h=$(sha1 "${!#}"); echo "$h" >> "$M/keychain"
      fails add && { cancelled SecTrustSettingsSetTrustSettings; return 1; }
      fails wait && { [ -n "${ALARM-}" ] && return 142; log "waits for ever"; return 1; }
      fails dies && return 130
      fails quits && return 131
      fails term && kill -TERM $$
      echo "$h" >> "$M/trust" ;;
    "remove-trusted-cert -d")
      [ -e "$OUT/not-undone.txt" ] && log "warned before remove-trusted-cert"
      [ -s "$M/trust" ] || { echo "SecTrustSettingsRemoveTrustSettings: No Trust Settings were found." >&2; return 1; }
      h=$(sha1 "$3")
      grep -qx "$h" "$M/trust" || {
        echo "SecTrustSettingsRemoveTrustSettings: The specified item could not be found in the keychain." >&2
        return 1
      }
      fails remove && { cancelled SecTrustSettingsRemoveTrustSettings; return 1; }
      fails quit && { rm "$M/fail-quit"; kill -QUIT $$; return 131; }  # once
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
    security)
      [ "$2" = remove-trusted-cert ] && fails sudo && { echo "sudo: a password is required" >&2; return 1; }
      "$@" ;;
    perl) local ALARM=$4; shift 4; "$@" ;;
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
  echo '{"path": "/auto/done"}' >> "$OUT/capture-1.jsonl"
  [ -z "${KILL_AT_OPEN-}" ] || kill -s "$KILL_AT_OPEN" $$
}
xcrun() { log "xcrun $*"; }
sw_vers() { echo 15.0; }
xcodebuild() { echo Xcode; }
swiftc() { return 1; }
curl() { :; }
osascript() { :; }
screencapture() { log "screencapture $*"; }
sleep() { command sleep 0.1; }
export -f log fails cancelled sha1 security sudo python3 nc open xcrun sw_vers xcodebuild swiftc curl
export -f osascript screencapture sleep
exec "$BASH" "$@"  # this bash, not another version, which may not see the functions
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


def run_apple(tmp_path: Path, *args: str, rule: str = RULE_DEFAULT, fail: str = "", keychain: str = "",
              trust: str | None = None, **env: str) -> AppleRun:
    tree, m, tmp = tmp_path / "tree", tmp_path / "m", tmp_path / "tmp"
    for d in (tree / "scripts", m, tmp):
        d.mkdir(parents=True)
    script = tree / "scripts" / "apple_capture.sh"
    script.write_text(APPLE.read_text(encoding="utf-8").replace("/etc/hosts", "hosts.test"),
                      encoding="utf-8", newline="\n")
    (tree / "hosts.test").write_text("127.0.0.1 localhost\n", encoding="utf-8", newline="\n")
    for name, text in [("rule", rule), ("ca.pem", TEST_CA), ("keychain", keychain),
                       ("trust", keychain if trust is None else trust)]:
        (m / name).write_text(text, encoding="utf-8", newline="\n")
    for step in fail.split():
        (m / f"fail-{step}").touch()
    path = tool_path()
    base = {k: v for k, v in os.environ.items()
            if k not in ("CI", "GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "OUT", "KILL_AT_OPEN")}
    proc = subprocess.run(
        [BASH, "-c", APPLE_STUBS, "bash", script.as_posix(), *args], cwd=tree, capture_output=True, text=True,
        timeout=300, env=dict(base, PATH=path, M=m.as_posix(), TMPDIR=tmp.as_posix(),
                              OUT="../out",  # from cwd: to the script, D:/... is not absolute
                              **env))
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
    warning = next(line for line in run.lines if line.startswith(RULE_WARNING))
    assert f'"{DOCS_0_6_1}" in docs/development.md' in warning
    assert f"\n### {DOCS_0_6_1}\n" in DOCS.read_text(encoding="utf-8")
    # left as it was found, and the keychain too
    assert run.state("rule") == RULE_ALLOW
    assert run.state("keychain") == run.state("trust") == keychain
    assert ("open -a Safari https://tamamo-capture.test:8443/auto" in run.state("log")) == ("--no-mac" not in args)


@needs_bash
def test_apple_adds_the_ca_and_removes_it(tmp_path):
    # the trust setting goes before the CA, and another certificate's stays
    other = "0" * 40 + "\n"
    run = run_apple(tmp_path, "--no-sim", keychain=other)
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert "::warning::" not in run.proc.stdout
    log = run.state("log")
    steps = ["sudo security add-trusted-cert -d -r trustRoot ", "open -a Safari ",
             "sudo security remove-trusted-cert -d ", f"sudo security delete-certificate -Z {TEST_CA_SHA1} "]
    assert [log.count(step) for step in steps] == [1] * len(steps), log
    assert sorted(steps, key=log.index) == steps, log
    assert run.state("keychain") == run.state("trust") == other
    assert run.state("rule") == RULE_DEFAULT
    assert not list((tmp_path / "tmp").iterdir())


@needs_bash
@pytest.mark.parametrize("keychain", ["", "0" * 40 + "\n"], ids=["no-settings", "other-settings"])
def test_apple_stops_when_the_ca_is_not_trusted(tmp_path, keychain):
    # the dialog of add-trusted-cert cancelled: no Safari round without the CA. The CA is in
    # the keychain by then, without a trust setting, and is deleted all the same
    run = run_apple(tmp_path, "--no-sim", fail="add", keychain=keychain)
    assert run.proc.returncode == 1, run.proc.stdout + run.proc.stderr
    assert run.after("::error::could not add the CA as a trusted root") == "::endgroup::"
    assert "open -a Safari" not in run.state("log")
    assert "::warning::" not in run.proc.stdout
    assert run.state("keychain") == run.state("trust") == keychain
    assert not list((tmp_path / "tmp").iterdir())


@needs_bash
@pytest.mark.parametrize("sig", ["TERM", "HUP", "QUIT"])
@pytest.mark.parametrize("fail", ["delete", ""], ids=["undo-fails", "undone"])
def test_apple_exit_status_after_a_signal(tmp_path, fail, sig):
    # a signal during the Safari round: 3 if something could not be undone, else the run
    # ends by the signal (Ctrl+\ too: Apple's bash does not ignore it)
    run = run_apple(tmp_path, "--no-sim", fail=fail, KILL_AT_OPEN=sig)
    assert "open -a Safari" in run.state("log")
    if fail:
        assert run.proc.returncode == 3, run.proc.stdout + run.proc.stderr
        # once: the undo is not run again on exit
        assert [line for line in run.lines if line.startswith("::warning::")] == [
            f"::warning::could not undo: the CA in the System keychain (SHA-1 {TEST_CA_SHA1})"], run.proc.stdout
        assert run.state("keychain") == TEST_CA_SHA1 + "\n"
    else:
        if os.name == "posix":  # 131: a bash that ignores SIGQUIT once its trap is gone
            ends = [-getattr(signal, f"SIG{sig}")] + [131] * (sig == "QUIT")
            assert run.proc.returncode in ends, run.proc.stdout + run.proc.stderr
        assert run.proc.returncode not in (0, 1, 3)
        assert "::warning::" not in run.proc.stdout
        assert run.state("keychain") == run.state("trust") == ""
    assert run.state("rule") == RULE_DEFAULT


@needs_bash
def test_apple_ca_stays_when_its_trust_setting_stays(tmp_path):
    # the dialog of remove-trusted-cert cancelled: no trust setting without its CA, so both
    # stay, and the warning gives the commands that remove them
    run = run_apple(tmp_path, "--no-sim", fail="remove")
    assert run.proc.returncode == 3, run.proc.stdout + run.proc.stderr
    assert "open -a Safari" in run.state("log")
    assert "delete-certificate" not in run.state("log")
    assert run.state("keychain") == run.state("trust") == TEST_CA_SHA1 + "\n"
    warning = (f"::warning::could not undo: the CA (SHA-1 {TEST_CA_SHA1}) and its trust setting, which stay in "
               "the System keychain (SecTrustSettingsRemoveTrustSettings: The authorization was canceled by the "
               "user.); to remove them, run in Terminal on the Mac, where a dialog asks for an administrator's "
               "password (the second command also if the first says that there is no trust setting):")
    assert [line for line in run.lines if line.startswith("::warning::")] == [warning], run.proc.stdout
    work = next((tmp_path / "tmp").glob("tamamo-apple.*"))
    m = re.fullmatch(r'sudo security remove-trusted-cert -d "(.*)/ca\.pem"', run.after(warning))
    assert m and m.group(1).endswith("/" + work.name), run.proc.stdout  # Git Bash: /d/... for D:/...
    # on a line of its own: the first fails if there is no trust setting to remove
    assert run.after("sudo security remove-trusted-cert") == (
        f"sudo security delete-certificate -Z {TEST_CA_SHA1} /Library/Keychains/System.keychain")
    assert (work / "ca.pem").read_text(encoding="utf-8") == TEST_CA
    kept = next(line for line in run.lines if line.startswith("kept "))
    assert kept.endswith(": the CA (ca.pem), /etc/hosts from before the run (hosts.before)".replace(
        "/etc/hosts", "hosts.test")), kept


@needs_bash
def test_apple_ca_stays_when_sudo_is_refused(tmp_path):
    # an error that is not one of the two for a CA without a trust setting: both stay
    run = run_apple(tmp_path, "--no-sim", fail="sudo")
    assert run.proc.returncode == 3, run.proc.stdout + run.proc.stderr
    assert "delete-certificate" not in run.state("log")
    assert run.state("keychain") == run.state("trust") == TEST_CA_SHA1 + "\n"
    assert "(sudo: a password is required)" in run.proc.stdout


@needs_bash
def test_apple_ctrl_backslash_during_the_undo(tmp_path):
    # it ends the command that the undo waits for, not the script: the steps after it run,
    # once, and the script says what stays
    run = run_apple(tmp_path, "--no-sim", fail="quit")
    assert run.proc.returncode == 3, run.proc.stdout + run.proc.stderr
    warnings = [line for line in run.lines if line.startswith("::warning::")]
    assert len(warnings) == 1 and "and its trust setting, which stay in the System keychain" in warnings[0], warnings
    assert run.state("log").count("sudo security remove-trusted-cert") == 1
    assert (tmp_path / "tree" / "hosts.test").read_text(encoding="utf-8") == "127.0.0.1 localhost\n"
    # the same in a file, for a Terminal window that was closed
    noted = (tmp_path / "out" / "not-undone.txt").read_text(encoding="utf-8").splitlines()
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", noted[0]), noted
    i = run.lines.index(warnings[0])
    assert noted[1:] == [warnings[0].removeprefix("::warning::")] + run.lines[i + 1:i + 3]


@needs_bash
def test_apple_undo_goes_on_when_its_file_cannot_be_written(tmp_path):
    (tmp_path / "out" / "not-undone.txt").mkdir(parents=True)
    run = run_apple(tmp_path, "--no-sim", fail="remove")
    assert run.proc.returncode == 3, run.proc.stdout + run.proc.stderr
    assert len([line for line in run.lines if line.startswith("::warning::could not undo: the CA ")]) == 1
    assert (tmp_path / "tree" / "hosts.test").read_text(encoding="utf-8") == "127.0.0.1 localhost\n"
    assert run.lines[-1].startswith("kept ")


@needs_bash
def test_apple_failed_add_removes_an_older_trust_setting(tmp_path):
    # the CA of --state can have a trust setting without being in the keychain, from an
    # answer to the dialog after an earlier run had ended: the undo removes it too
    state = tmp_path / "state"
    state.mkdir()
    (state / "ca.pem").write_text(TEST_CA, encoding="utf-8", newline="\n")
    run = run_apple(tmp_path, "--no-sim", "--state", state.as_posix(), fail="add", trust=TEST_CA_SHA1 + "\n")
    assert run.proc.returncode == 1, run.proc.stdout + run.proc.stderr
    assert "::warning::" not in run.proc.stdout
    assert run.state("keychain") == run.state("trust") == ""


@needs_bash
@pytest.mark.parametrize("fail", ["term", "dies", "quits"],
                         ids=["signal", "ctrl-c-only-to-sudo", "ctrl-backslash-only-to-sudo"])
@pytest.mark.parametrize("keychain", ["", "0" * 40 + "\n"], ids=["no-settings", "other-settings"])
def test_apple_signal_during_the_dialog_that_adds_the_ca(tmp_path, keychain, fail):
    # the CA is deleted, and macOS says that it has no trust setting. But the dialog can
    # still be open, and an answer makes one: the script says so, with the command
    run = run_apple(tmp_path, "--no-sim", fail=fail, keychain=keychain)
    assert run.proc.returncode == 3, run.proc.stdout + run.proc.stderr
    # before the command that can wait behind that dialog
    assert "warned before remove-trusted-cert" in run.state("log")
    assert "open -a Safari" not in run.state("log")
    assert run.state("keychain") == run.state("trust") == keychain
    warnings = [line for line in run.lines if line.startswith("::warning::")]
    assert len(warnings) == 1 and "if the dialog that adds it is still open: cancel it" in warnings[0], warnings
    work = next((tmp_path / "tmp").glob("tamamo-apple.*"))
    m = re.fullmatch(r'sudo security remove-trusted-cert -d "(.*)/ca\.pem"', run.after(warnings[0]))
    assert m and m.group(1).endswith("/" + work.name), run.proc.stdout
    assert (work / "ca.pem").read_text(encoding="utf-8") == TEST_CA


@needs_bash
@pytest.mark.parametrize("fail", ["delete", "add delete"], ids=["after-the-rounds", "after-a-failed-add"])
def test_apple_ca_that_cannot_be_deleted_is_reported(tmp_path, fail):
    run = run_apple(tmp_path, "--no-sim", fail=fail)
    assert run.proc.returncode == 3, run.proc.stdout + run.proc.stderr
    assert [line for line in run.lines if line.startswith("::warning::")] == [
        f"::warning::could not undo: the CA in the System keychain (SHA-1 {TEST_CA_SHA1})"], run.proc.stdout
    assert run.state("trust") == ""


@needs_bash
def test_apple_on_a_github_runner_the_ca_stays(tmp_path):
    # added without a dialog, but removing its trust setting would ask in one, which nobody
    # answers. The runner is discarded after the job
    run = run_apple(tmp_path, "--no-sim", CI="true", GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted")
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert "::warning::" not in run.proc.stdout
    assert "the CA stays in the System keychain" in run.proc.stdout
    log = run.state("log")
    assert "open -a Safari" in log
    assert "remove-trusted-cert" not in log and "delete-certificate" not in log
    assert run.state("keychain") == run.state("trust") == TEST_CA_SHA1 + "\n"
    assert not list((tmp_path / "tmp").iterdir())


@needs_bash
@pytest.mark.parametrize("fail", ["wait", "add"])
def test_apple_on_a_github_runner_a_dialog_is_given_up(tmp_path, fail):
    # should macOS ask after all, only the alarm ends the wait before the job's time limit
    run = run_apple(tmp_path, "--no-sim", fail=fail, CI="true", GITHUB_ACTIONS="true",
                    RUNNER_ENVIRONMENT="github-hosted")
    assert run.proc.returncode == 1, run.proc.stdout + run.proc.stderr
    assert "waits for ever" not in run.state("log")
    assert run.after("::error::could not add the CA as a trusted root") == "::endgroup::"
    assert "open -a Safari" not in run.state("log")


@needs_bash
def test_apple_runner_variable_alone_is_not_a_github_runner(tmp_path):
    # left in the shell of a Mac of one's own: the CA is removed as on any such Mac
    run = run_apple(tmp_path, "--no-sim", RUNNER_ENVIRONMENT="github-hosted")
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert "open -a Safari" in run.state("log")
    assert run.state("keychain") == run.state("trust") == ""


@needs_bash
@pytest.mark.parametrize("ci,runner", [("true", "self-hosted"), ("true", ""), ("1", ""), ("true", "github-hosted")])
def test_apple_on_another_runner_the_ca_is_not_added(tmp_path, ci, runner):
    # nobody answers the dialog, and it can stay open after the job: an answer would trust
    # the CA when nothing is left to remove it
    run = run_apple(tmp_path, "--no-sim", CI=ci, RUNNER_ENVIRONMENT=runner)
    assert run.proc.returncode == 1, run.proc.stdout + run.proc.stderr
    assert run.after("::error::macOS asks in a dialog before it trusts the CA") == "::endgroup::"
    assert "trusted-cert" not in run.state("log") and "open -a Safari" not in run.state("log")
    assert run.state("keychain") == run.state("trust") == ""
    assert not list((tmp_path / "tmp").iterdir())


@needs_bash
def test_apple_on_another_runner_with_the_ca_already(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "ca.pem").write_text(TEST_CA, encoding="utf-8", newline="\n")
    run = run_apple(tmp_path, "--no-sim", "--state", state.as_posix(), keychain=TEST_CA_SHA1 + "\n", CI="true",
                    RUNNER_ENVIRONMENT="self-hosted")
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert "open -a Safari" in run.state("log") and "trusted-cert" not in run.state("log")
    assert run.state("keychain") == run.state("trust") == TEST_CA_SHA1 + "\n"


@pytest.mark.skipif(os.name != "posix", reason="exec in Git Bash's perl starts a new process, without the alarm")
def test_apple_alarm_ends_the_command():
    # the perl of the script, with sleep instead of security
    m = re.search(r"sudo (perl -e '[^']+') 120 \\\n\s*security add-trusted-cert ", APPLE.read_text(encoding="utf-8"))
    assert m
    if BASH is None or shutil.which("perl") is None:
        pytest.skip("no bash or no perl")
    start = time.monotonic()
    assert run_probe(f"{m.group(1)} 1 sleep 40", capture_output=True).returncode != 0
    assert time.monotonic() - start < 30
    for command, rc in [("true", 0), ("false", 1)]:
        assert run_probe(f"{m.group(1)} 30 {command}", capture_output=True).returncode == rc


@needs_bash
def test_apple_rule_that_cannot_be_read_is_said(tmp_path):
    run = run_apple(tmp_path, "--no-sim", "--no-mac", fail="read")
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert "could not read the rule com.apple.trust-settings.admin" in run.lines


@needs_bash
@pytest.mark.parametrize("fail", ["list", "empty", "list dies"], ids=["fails", "empty", "after-ctrl-c"])
def test_apple_keychain_that_cannot_be_listed_is_reported(tmp_path, fail):
    run = run_apple(tmp_path, "--no-sim", fail=fail)
    assert run.proc.returncode == 3, run.proc.stdout + run.proc.stderr
    warnings = [line for line in run.lines if line.startswith("::warning::")]
    assert len(warnings) == 1 + ("dies" in fail), run.proc.stdout
    noted = (tmp_path / "out" / "not-undone.txt").read_text(encoding="utf-8").splitlines()
    assert all(line.removeprefix("::warning::") in noted for line in warnings), noted
    if "dies" in fail:  # Ctrl+C at the dialog that adds the CA: it can still be open
        assert "if the dialog that adds it is still open: cancel it" in warnings.pop(0)
        run.lines = run.lines[run.lines.index(warnings[0]):]
    assert "(it could not be listed to look for them)" in warnings[0], run.proc.stdout
    # both are left: a command for each
    assert run.after(warnings[0]).startswith("sudo security remove-trusted-cert -d ")
    assert run.after("sudo security remove-trusted-cert").startswith(
        f"sudo security delete-certificate -Z {TEST_CA_SHA1} ")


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
TMP_STATE= WORK= SERVER= UDID=${UDID-SIM-1} SIM_NAME=cap-18.0-x HOSTS=0 CA_SHA1= KEEP=0
LEFT=${LEFT_BEFORE:-0} SIG=
%s
[ -z "${SEND-}" ] || kill -s "$SEND" $$
exit $([ -z "${SEND_AT_EXIT-}" ] || kill -s "$SEND_AT_EXIT" $$; echo 0)
"""
SIM_CALLS = ["xcrun simctl shutdown SIM-1", "xcrun simctl delete SIM-1"]
SIM_WARNING = "::warning::could not delete the simulator SIM-1 (cap-18.0-x)"


def run_sim_probe(tmp_path: Path, **env: str) -> tuple[subprocess.CompletedProcess, list[str]]:
    text = APPLE.read_text(encoding="utf-8")
    defs = "\n".join(definition(APPLE, name)
                     for name in ("undo_failed", "left", "ca_remove", "sim_delete", "cleanup"))
    traps = "\n".join(line for line in text.splitlines() if line.startswith(("trap cleanup EXIT", "trap 'SIG=")))
    log = tmp_path / "log"
    base = {k: v for k, v in os.environ.items() if k not in ("SEND", "SEND_IN_SIM", "SEND_AT_EXIT", "DELETE_RC",
                                                             "LEFT_BEFORE", "UDID", "LIST", "LISTED", "NO_PIPEFAIL")}
    proc = run_probe(SIM_PROBE % (defs, traps),
                     env=dict(base, LOG=log.as_posix(), OUT=tmp_path.as_posix(),
                              PYTHON=Path(sys.executable).as_posix(), **env),
                     stdin=subprocess.DEVNULL, capture_output=True, text=True)
    return proc, log.read_text(encoding="utf-8").splitlines() if log.exists() else []


@needs_bash
def test_apple_sim_delete_failure_is_reported(tmp_path):
    proc, log = run_sim_probe(tmp_path, DELETE_RC="1")
    assert log == SIM_CALLS
    assert proc.stdout.splitlines() == [SIM_WARNING]
    assert proc.returncode == 3
    noted = (tmp_path / "not-undone.txt").read_text(encoding="utf-8").splitlines()
    assert noted[1:] == [SIM_WARNING.removeprefix("::warning::")]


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
    noted = (tmp_path / "not-undone.txt").read_text(encoding="utf-8").splitlines()
    assert ["::warning::" + noted[1], *noted[2:]] == proc.stdout.splitlines()


@needs_bash
def test_apple_simulator_not_listed_keeps_no_work_directory(tmp_path):
    # after a simctl create that failed, in the main loop: the simulator that may be left is
    # reported, but the work directory holds nothing that deletes it and is not kept for it
    defs = "\n".join(definition(APPLE, name) for name in ("undo_failed", "left", "sim_delete"))
    probe = (f'xcrun() {{ echo "xcrun $*" >> "$LOG"; return 1; }}\n{defs}\n'
             'UDID= SIM_NAME=cap-18.0-x KEEP=0 LEFT=0\nsim_delete\necho "KEEP=$KEEP LEFT=$LEFT"\n')
    log = tmp_path / "log"
    proc = run_probe(probe, env=dict(os.environ, LOG=log.as_posix(), OUT=tmp_path.as_posix()),
                     stdin=subprocess.DEVNULL, capture_output=True, text=True)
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


def test_apple_traps_are_set_before_the_first_change():
    # up to there Ctrl+C and Ctrl+\ have nothing to undo
    lines = APPLE.read_text(encoding="utf-8").splitlines()
    traps = [i for i, line in enumerate(lines) if line.startswith(("trap cleanup EXIT", "trap 'SIG="))]
    names = " ".join(lines[i] for i in traps)
    assert all(f"exit {128 + n}' {name}" in names for name, n in
               [("HUP", 1), ("INT", 2), ("QUIT", 3), ("PIPE", 13), ("TERM", 15)]), names
    assert max(traps) < next(i for i, line in enumerate(lines) if "$(mktemp " in line)


@needs_bash
@pytest.mark.parametrize("sig", ["TERM", "QUIT"])
@pytest.mark.parametrize("left", ["1", "0"], ids=["undo-failed", "undone"])
def test_apple_signal_pending_at_exit_still_undoes(tmp_path, left, sig):
    # a signal that is still pending when the run exits gets its trap run before the first
    # command of the EXIT trap: that trap must not end the shell before the undo
    proc, log = run_sim_probe(tmp_path, SEND_AT_EXIT=sig, LEFT_BEFORE=left)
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


def docs_blocks(section: str) -> list[str]:
    """The shell blocks of the docs section SECTION, in order, unindented."""
    text = DOCS.read_text(encoding="utf-8")
    start = text.index(f"\n### {section}\n")
    end = text.find("\n#", start + 1)
    return [textwrap.dedent(body) for _, body in
            re.findall(r"^( *)```shell\n(.*?)^\1```$", text[start:end], re.S | re.M)]


def docs_block(section: str, needle: str) -> str:
    """The one shell block of the docs section SECTION that contains NEEDLE, unindented."""
    blocks = docs_blocks(section)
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
# security, sudo, plutil and openssl (without the \r of Git's openssl on Windows) for the
# docs' blocks that reset the administrator trust settings. trust-settings-export copies
# $K/trust.plist, or fails with the message in $K/export-error if that exists.
# find-certificate -a -Z -p prints the certificates named in $K/search (the search list) or,
# for the system roots, in $K/roots, each one $K/<name>.pem after its SHA-256 and SHA-1.
# With -c NAME instead of -p it prints the hashes of the system roots with that name.
# trust-settings-import checks its file as macOS does and replaces trust.plist with it, or,
# if $K/cancel exists, fails as a cancelled dialog does and removes $K/cancel.
# add-trusted-cert, which writes to the System keychain, needs sudo and a certificate, and
# writes its options and the SHA-1 of its file to $K/added. plutil -extract walks a key path
# with Python's plistlib.
DOCS_TRUST_STUBS = r"""
openssl() { command openssl "$@" | tr -d '\r'; return "${PIPESTATUS[0]}"; }
fingerprint() { openssl x509 -in "$2" -noout -fingerprint "-$1" | sed 's/.*=//; s/://g'; }
items() {
  local n
  for n in $(cat "$1"); do
    openssl x509 -in "$K/$n.pem" -noout -subject | grep -qF -- "${2:-}" || continue
    echo "SHA-256 hash: $(fingerprint sha256 "$K/$n.pem")
SHA-1 hash: $(fingerprint sha1 "$K/$n.pem")"
    cat "$K/$n.pem"
  done
}
security() {
  case "$1 $2" in
    "trust-settings-export -d")
      if [ -e "$K/export-error" ]; then
        echo "SecTrustSettingsCreateExternalRepresentation: $(cat "$K/export-error")" >&2; return 1
      fi
      cp "$K/trust.plist" "$3" ;;
    "find-certificate -a")
      if [ "$*" = "find-certificate -a -Z -p" ]; then items "$K/search"
      elif [ "$*" = "find-certificate -a -Z -p /System/Library/Keychains/SystemRootCertificates.keychain" ]; then
        items "$K/roots"
      elif [ "${*:1:4} $6" = "find-certificate -a -Z -c /System/Library/Keychains/SystemRootCertificates.keychain" ]; then
        items "$K/roots" "$5" | grep '^SHA-'
      else return 1
      fi ;;
    "add-trusted-cert -d")
      [ -n "$ROOT" ] || { echo "SecCertificateAddToKeychain: Write permissions error." >&2; return 1; }
      local h; h=$(fingerprint sha1 "${@: -1}" 2>/dev/null)
      [ -n "$h" ] || { echo "Error reading file ${@: -1}" >&2; return 1; }
      echo "${*:1:$#-1} $h" >> "$K/added" ;;
    "trust-settings-import -d")
      if [ -e "$K/cancel" ]; then
        rm "$K/cancel"
        echo "SecTrustSettingsImportExternalRepresentation: The authorization was canceled by the user." >&2
        return 1
      fi
      "$PYTHON" -c '
import plistlib, sys
v = plistlib.load(open(sys.argv[1], "rb"))
sys.exit(not (v["trustVersion"] == 1 and isinstance(v["trustList"], dict)))
' "$3" && cp "$3" "$K/trust.plist" ;;
    *) return 1 ;;
  esac
}
sudo() { local ROOT=1; "$@"; }
plutil() {
  case "$1" in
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
"""
NOT_A_KEY = "0123456789ABCDEF0123456789ABCDEF01234567"
DOCS_0_6_1 = "If you ran apple_capture.sh from tamamo 0.6.1"
DOCS_NO_T = "run the block that lists the entries first"  # the error of the blocks that need t


def docs_trust_blocks() -> tuple[str, str]:
    """The docs' blocks that list the administrator trust settings and replace them with an
    empty list."""
    return docs_block(DOCS_0_6_1, "cert() {"), docs_block(DOCS_0_6_1, "trust-settings-import")


def docs_trust_setup(tmp_path: Path) -> tuple[Path, Path, dict[str, str], dict[str, str]]:
    """$K for DOCS_TRUST_STUBS and $TMPDIR, the PEMs and their SHA-1s.
    a: a system root; b: TEST_CA_2, in two keychains; c: a lookalike of b, listed first;
    d: a trust setting whose certificate is in no keychain"""
    pems = {"a": TEST_CA, "b": TEST_CA_2, "c": TEST_CA_LOOKALIKE, "d": TEST_CA_3}
    sha = {name: hashlib.sha1(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper() for name, pem in pems.items()}
    k, tmp = tmp_path / "k", tmp_path / "tmp"
    k.mkdir()
    tmp.mkdir()
    for name, pem in pems.items():
        (k / f"{name}.pem").write_text(pem, encoding="utf-8", newline="\n")
    for name, text in (("search", "c b b\n"), ("roots", "a\n")):
        (k / name).write_text(text, encoding="utf-8", newline="\n")
    # e: a name that is not a SHA-1
    docs_trust_write(k, "".join(docs_trust_entry(name) for name in
                                [*(sha[n] for n in "abcd"), "kSecTrustRecordDefaultRootCert"]))
    return k, tmp, pems, sha


def docs_trust_entry(name: str) -> str:
    """An entry of trust.plist, on one line. A key below it that looks like a SHA-1 is not
    an entry, nor is a string that looks like a key."""
    return (f"\t\t<key>{name}</key><dict><key>issuer</key><dict><key>{NOT_A_KEY}</key><string>x</string></dict>"
            f"<key>note</key><string>&lt;key&gt;{NOT_A_KEY}&lt;/key&gt;</string>"
            "<key>trustSettings</key><array/></dict>\n")


def docs_trust_write(k: Path, entries: str) -> None:
    (k / "trust.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n\t<key>trustList</key>\n\t<dict>\n'
        f"{entries}\t</dict>\n\t<key>trustVersion</key>\n\t<integer>1</integer>\n</dict>\n</plist>\n",
        encoding="utf-8", newline="\n")


def run_docs_trust(probe: str, tmp_path: Path, k: Path, tmp: Path) -> subprocess.CompletedProcess:
    return run_probe(DOCS_TRUST_STUBS + probe, cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True,
                     text=True, env=dict(os.environ, PATH=tool_path(), K=k.as_posix(), TMPDIR=tmp.as_posix(),
                                         PYTHON=Path(sys.executable).as_posix()))


def trust_list(k: Path) -> dict:
    return plistlib.loads((k / "trust.plist").read_bytes())["trustList"]


@needs_bash
def test_docs_0_6_1_lists_the_trust_settings(tmp_path):
    # each entry, sorted as plutil writes the keys of a dictionary, below it the names of its
    # certificate, escaped, and whether it is a system root. A name never reaches the shell
    k, tmp, _, sha = docs_trust_setup(tmp_path)
    proc = run_docs_trust(docs_trust_blocks()[0], tmp_path, k, tmp)
    lines = proc.stdout.splitlines()
    below, name = {}, None
    for line in lines:
        if re.fullmatch("[0-9A-Za-z]+", line):
            name = line
            below[name] = []
        else:
            below[name].append(line)
    other = "kSecTrustRecordDefaultRootCert"
    assert list(below) == sorted([*(sha[n] for n in "abcd"), other]), proc.stdout + proc.stderr
    assert "tamamo capture test" in below[sha["a"]][0] and "tamamo capture test," not in below[sha["a"]][0]
    assert "tamamo capture test 2" in below[sha["b"]][0]
    assert "tamamo capture test 2" in below[sha["c"]][0]
    assert below[sha["c"]][0].endswith("$(touch pwned)\\1B[2J"), below  # ESC as \1B
    assert [len(below[sha[n]]) for n in "abc"] == [3, 2, 2], below  # subject, issuer
    assert [n for n in "abc" if "  a system root" in below[sha[n]]] == ["a"], below
    assert below[sha["d"]] == below[other] == ["  in no keychain"], below
    assert "\x1b" not in proc.stdout
    assert not list(tmp_path.rglob("pwned"))


@needs_bash
@pytest.mark.parametrize("case", ["listed", "export-fails", "cancelled", "cancelled-then-again", "no-t"])
def test_docs_0_6_1_resets_the_trust_settings(tmp_path, case):
    # the import leaves no entry, whatever the old settings were, also if they cannot be
    # exported. A cancelled dialog changes nothing, and the block can run again. In a new
    # Terminal window t is empty, and the block writes and imports nothing
    listing, reset = docs_trust_blocks()
    k, tmp, _, _ = docs_trust_setup(tmp_path)
    before = trust_list(k)
    assert len(before) == 5
    if case == "export-fails":
        (k / "export-error").write_text("The trust settings are corrupt.", encoding="utf-8")
    if case.startswith("cancelled"):
        (k / "cancel").write_text("", encoding="utf-8")
    probe = listing + ("unset t\n" if case == "no-t" else "") + reset * (2 if case == "cancelled-then-again" else 1)
    proc = run_docs_trust(probe, tmp_path, k, tmp)
    if case in ("cancelled", "no-t"):
        assert trust_list(k) == before
        assert proc.returncode != 0
        assert (DOCS_NO_T if case == "no-t" else "canceled by the user") in proc.stderr, proc.stderr
    else:
        assert trust_list(k) == {}, proc.stdout + proc.stderr
        assert proc.returncode == 0, proc.stdout + proc.stderr


@needs_bash
def test_docs_0_6_1_check_after_the_reset(tmp_path):
    # the command that the docs give to see that no entry is left
    m = re.search(r"To check, run `([^`]*)`", DOCS.read_text(encoding="utf-8"))
    assert m, "the sentence after the import"
    listing, reset = docs_trust_blocks()
    k, tmp, _, sha = docs_trust_setup(tmp_path)
    proc = run_docs_trust(f"{listing}echo [1]\n{m.group(1)}\n{reset}echo [2]\n{m.group(1)}\n", tmp_path, k, tmp)
    old, new = proc.stdout.split("[1]\n")[1].split("[2]\n")
    assert sha["b"] in old
    assert "<dict/>" in new and "<key>" not in new, proc.stdout + proc.stderr


def docs_trust_sha256(pem: str) -> str:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()


def docs_trust_company_root(tmp_path: Path, pem: str) -> str:
    """The docs' block that shows the user's own file, here one with a space in its name."""
    (tmp_path / "company root.pem").write_text(pem, encoding="utf-8", newline="\n")
    return docs_block(DOCS_0_6_1, "f='<certificate file>'").replace("<certificate file>", "company root.pem")


@needs_bash
@pytest.mark.parametrize("options", ["", "ssl", "ssl eap"])
def test_docs_0_6_1_trusts_a_certificate_again(tmp_path, options):
    # the file that the user names, after its names and its SHA-256, for every use or, with
    # the options that the text gives, for some
    text = DOCS.read_text(encoding="utf-8")
    m = re.search(r"add `-p (\w+)` after `(-\w)`, and repeat `-p` for other uses, such as `-p (\w+)`", text)
    assert m and [m.group(1), m.group(3)] == ["ssl", "eap"], "names that policyStringToOid of security knows"
    # macOS rejects trustRoot for a certificate that is not a root, and trustAsRoot for a root
    assert "to trust another certificate, replace `trustRoot` with `trustAsRoot`" in text
    k, tmp, pems, sha = docs_trust_setup(tmp_path)
    trust = docs_block(DOCS_0_6_1, "-r trustRoot")
    uses = "".join(f" -p {name}" for name in options.split())
    trust = trust.replace(f" {m.group(2)} ", f" {m.group(2)}{uses} ", 1)
    proc = run_docs_trust(docs_trust_company_root(tmp_path, pems["b"]) + trust, tmp_path, k, tmp)
    assert docs_trust_sha256(pems["b"]) in proc.stdout.replace(":", ""), proc.stdout + proc.stderr
    assert re.findall("^(subject|issuer)=.*tamamo capture test 2", proc.stdout, re.M) == ["subject", "issuer"]
    assert (k / "added").read_text(encoding="utf-8").splitlines() == [
        f"add-trusted-cert -d{uses} -r trustRoot -k /Library/Keychains/System.keychain {sha['b']}"], proc.stderr


@needs_bash
@pytest.mark.parametrize("case", ["a", "b", "d", "lowercase", "no-t", "t-removed"])
def test_docs_0_6_1_sets_never_trust_again(tmp_path, case):
    # the certificate with the SHA-1 that the user copied, a system root (a) or another (b),
    # and none if it is in no keychain (d), if the SHA-1 is in small letters, or if t is
    # empty in a new Terminal window or its directory is gone. Each block runs in its own
    # subshell, because ${t:?} ends a script but not the shell of a user
    listing, reset = docs_trust_blocks()
    take, deny = docs_block(DOCS_0_6_1, "cert '<SHA-1>'"), docs_trust_deny("deny.pem")
    k, tmp, pems, sha = docs_trust_setup(tmp_path)
    chosen = {"lowercase": sha["a"].lower(), "no-t": sha["a"], "t-removed": sha["a"]}.get(case) or sha[case]
    lose = {"no-t": "unset t\n", "t-removed": 'rm -rf "$t"\n'}.get(case, "")
    probe = (listing + reset + docs_trust_company_root(tmp_path, pems["b"]) + lose +
             f"echo [1]\n(\n{take.replace('<SHA-1>', chosen, 1)})\n(\n{deny})\n")
    proc = run_docs_trust(probe, tmp_path, k, tmp)
    shown = proc.stdout.split("[1]\n")[1]
    added = k / "added"
    if case in ("a", "b"):
        assert re.search(r"^subject=.*tamamo capture test" + (" 2$" if case == "b" else "$"), shown, re.M), shown
        assert docs_trust_sha256(pems[case]) in shown.replace(":", ""), shown
        assert added.read_text(encoding="utf-8").splitlines() == [
            f"add-trusted-cert -d -r deny -k /Library/Keychains/System.keychain {chosen}"], proc.stderr
    else:
        assert "subject" not in shown, proc.stdout
        assert not added.exists(), added.read_text(encoding="utf-8")
        assert proc.stderr.count(DOCS_NO_T) == (2 if case == "no-t" else 0), proc.stderr


def docs_trust_deny(name: str) -> str:
    """The docs' block that sets Never Trust for the file NAME in $t."""
    found = [block for block in docs_blocks(DOCS_0_6_1) if "-r deny" in block and f"/{name}\"" in block]
    assert len(found) == 1, name
    return found[0]


@needs_bash
@pytest.mark.parametrize("case", ["file", "no-file", "no-t"])
def test_docs_0_6_1_sets_never_trust_again_from_a_file(tmp_path, case):
    # the file that the user names, not the company's root that f still holds, and nothing
    # if there is no such file or t is empty in a new Terminal window
    listing, reset = docs_trust_blocks()
    k, tmp, pems, sha = docs_trust_setup(tmp_path)
    if case != "no-file":
        (tmp_path / "bad ca.pem").write_text(pems["d"], encoding="utf-8", newline="\n")
    take = docs_block(DOCS_0_6_1, "cp '<certificate file>'").replace("<certificate file>", "bad ca.pem")
    probe = (listing + reset + docs_trust_company_root(tmp_path, pems["b"]) + ("unset t\n" if case == "no-t" else "") +
             f"echo [1]\n(\n{take})\n(\n{docs_trust_deny('other.pem')})\n")
    proc = run_docs_trust(probe, tmp_path, k, tmp)
    shown, added = proc.stdout.split("[1]\n")[1], k / "added"
    if case == "file":
        assert re.search("^subject=.*tamamo capture test 3$", shown, re.M), shown
        assert docs_trust_sha256(pems["d"]) in shown.replace(":", ""), shown
        assert added.read_text(encoding="utf-8").splitlines() == [
            f"add-trusted-cert -d -r deny -k /Library/Keychains/System.keychain {sha['d']}"], proc.stderr
    else:
        assert "subject" not in shown, proc.stdout
        assert not added.exists(), added.read_text(encoding="utf-8")
        guards = proc.stderr.count(DOCS_NO_T)
        assert guards == (2 if case == "no-t" else 0), proc.stderr


@needs_bash
def test_docs_0_6_1_finds_a_system_root_by_name(tmp_path):
    # the command for a distrusted root whose entry a process removed
    m = re.search(r"If the root is not in the list, `([^`]*)` prints its SHA-1", DOCS.read_text(encoding="utf-8"))
    assert m, "the sentence before the block"
    k, tmp, _, sha = docs_trust_setup(tmp_path)
    (k / "roots").write_text("d a\n", encoding="utf-8", newline="\n")
    proc = run_docs_trust(m.group(1).replace("<name>", "capture test 3") + "\n", tmp_path, k, tmp)
    assert re.findall("^SHA-1 hash: (.*)$", proc.stdout, re.M) == [sha["d"]], proc.stdout + proc.stderr


@needs_bash
def test_docs_0_6_1_pasted_hosts_block_runs_to_the_end(tmp_path):
    # sudo that asks for the password takes the pasted lines that bash has not read yet, so
    # the check and the removal of the CA's key must not be among them
    block = docs_block(DOCS_0_6_1, "/etc/hosts").replace("/etc/hosts", "hosts.test").replace("sed -i ''", "sed -i")
    assert "sudo sed" in block
    hosts = "127.0.0.1 localhost\n127.0.0.1 tamamo-capture.test\n::1 localhost127.0.0.1 tamamo-capture.test\n"
    (tmp_path / "hosts.test").write_text(hosts, encoding="utf-8", newline="\n")
    ca = tmp_path / "tmp" / "tamamo-capture-ca"
    ca.mkdir(parents=True)
    (ca / "ca.key").write_text("key", encoding="utf-8")
    block = block.replace(" /tmp/tamamo-capture-ca", "")  # not the real one
    assert "/tmp/tamamo" not in block.replace("${TMPDIR:-/tmp}/tamamo", "")
    proc = subprocess.run([BASH], input=('sudo() { cat > /dev/null; "$@"; }\n' + block).encode(), cwd=tmp_path,
                          capture_output=True, timeout=60,
                          env=dict(os.environ, PATH=tool_path(), TMPDIR=(tmp_path / "tmp").as_posix()))
    assert proc.stdout.decode().splitlines() == ["2:::1 localhost127.0.0.1 tamamo-capture.test"], proc.stderr
    assert not ca.exists()


@needs_bash
def test_docs_0_6_1_sets_two_certificates_again(tmp_path):
    # every block of the step, one after the other as in the docs: the company's root is
    # trusted, the system root and the other certificate denied, each setting on its own
    blocks = docs_blocks(DOCS_0_6_1)
    blocks = "".join(blocks[blocks.index(docs_trust_blocks()[0]):])
    k, tmp, pems, sha = docs_trust_setup(tmp_path)
    docs_trust_company_root(tmp_path, pems["b"])
    (tmp_path / "bad ca.pem").write_text(pems["d"], encoding="utf-8", newline="\n")
    blocks = blocks.replace("cp '<certificate file>'", "cp 'bad ca.pem'")
    proc = run_docs_trust(blocks.replace("<certificate file>", "company root.pem").replace("<SHA-1>", sha["a"]),
                          tmp_path, k, tmp)
    assert trust_list(k) == {}, proc.stdout + proc.stderr
    assert (k / "added").read_text(encoding="utf-8").splitlines() == [
        f"add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain {sha['b']}",
        f"add-trusted-cert -d -r deny -k /Library/Keychains/System.keychain {sha['a']}",
        f"add-trusted-cert -d -r deny -k /Library/Keychains/System.keychain {sha['d']}"], proc.stderr


def test_docs_0_6_1_resets_before_it_sets_again():
    # the import clears what was set before it, also a new Never Trust, and the settings can
    # still change until the rule is restored
    text = DOCS.read_text(encoding="utf-8")
    text = text[text.index(f"### {DOCS_0_6_1}"):]
    steps = ["security authorizationdb read com.apple.trust-settings.admin\n",
             "security authorizationdb write com.apple.trust-settings.admin\n", "If this prints `NO (-60005)`",
             "macOS 15.4 and later do not use the stored rule", "On macOS 15.0 to 15.3, update macOS before you go on",
             "If the other Mac's rule contains `allow`, do not use it",
             "security authorizationdb write com.apple.trust-settings.admin < rule.plist\n",
             "Skip this step if the Mac had macOS 15 or later every time that 0.6.1 ran", "cert() {",
             "Copy the list to a file", "sudo security trust-settings-import",
             "If the Terminal window closes on the way, type `bash` in a new one", "f='<certificate file>'",
             "add-trusted-cert -d -r trustRoot", "cert '<SHA-1>'", 'first}/deny.pem"\n',
             "compare the SHA-256 before the second one", "cp '<certificate file>'", 'first}/other.pem"\n',
             'rm -rf "$t"']
    assert [text.count(step) for step in steps] == [1] * len(steps)
    assert sorted(steps, key=text.index) == steps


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
