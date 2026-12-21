"""The capture tooling: the state directory of scripts/device_capture.py, which holds the
capture CA's key, and what scripts/apple_capture.sh and scripts/android_capture.sh do
before they touch the machine, and how they undo their changes."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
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


@pytest.mark.parametrize("script", [APPLE, ANDROID], ids=["apple", "android"])
def test_cleanup_ignores_signals_first(script):
    # a second Ctrl+C or SIGTERM would end bash inside the trap and skip the undo
    assert function_body(script, "cleanup")[0].startswith("trap '' INT TERM HUP")


def test_apple_cleanup_deletes_the_simulator_last():
    body = function_body(APPLE, "cleanup")

    def first(text: str) -> int:
        return next(i for i, line in enumerate(body) if text in line)

    assert first("kill \"$SERVER\"") == 1
    sim = first("sim_delete")
    assert sim == len(body) - 1
    assert not any("simctl" in line for line in body)  # only through sim_delete
    for step in ("remove-trusted-cert", "delete-certificate", "rule_restore", "/etc/hosts", 'rm -rf "$TMP_STATE"'):
        assert first(step) < sim, step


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


def test_apple_screenshot_only_in_ci():
    lines = [line for line in APPLE.read_text(encoding="utf-8").splitlines() if "screencapture" in line
             and not line.strip().startswith("#")]
    assert lines and all('[ -n "${CI:-}" ]' in line for line in lines)


def test_android_flags_set_before_the_change():
    text = ANDROID.read_text(encoding="utf-8")
    assert text.index('GRANTED="$GRANTED $pkg"') < text.index("pm grant")
    assert text.index("UNINSTALL=1") < text.index('adb install -g "$APK"')
    # a snapshot that was installed before is not granted every runtime permission
    assert "install -r -g" not in text
    assert 'adb install -r "$APK"' in text


def test_gitignore_leaves_out_capture_dirs_anywhere():
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    paths = ["capture-ca/ca.key", "captures/capture-x.jsonl",
             "scripts/capture-ca/ca.key", "scripts/captures/capture-x.jsonl"]
    proc = subprocess.run(["git", "check-ignore", "--no-index", *paths], cwd=ROOT,
                          capture_output=True, text=True, timeout=60)
    assert sorted(proc.stdout.split()) == sorted(paths), proc.stdout + proc.stderr


def test_checkouts_do_not_persist_credentials():
    yaml = pytest.importorskip("yaml")
    checkouts = 0
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for name, job in yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"].items():
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    checkouts += 1
                    assert (step.get("with") or {}).get("persist-credentials") is False, f"{path.name}: {name}"
    assert checkouts
