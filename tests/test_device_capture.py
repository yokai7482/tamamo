"""The state directory of scripts/device_capture.py, which holds the capture CA's key."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

pytest.importorskip("aioquic")  # device_capture.py imports the HTTP/3 server

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import device_capture  # noqa: E402

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
windows = pytest.mark.skipif(os.name != "nt", reason="Windows only")


@posix
def test_new_state_is_private(tmp_path):
    state = tmp_path / "a" / "capture-ca"
    device_capture.private_dir(state)
    assert state.stat().st_mode & 0o777 == 0o700


@posix
def test_state_others_can_write_is_refused(tmp_path):
    state = tmp_path / "capture-ca"
    state.mkdir()
    state.chmod(0o777)
    with pytest.raises(SystemExit, match="can be written by other users"):
        device_capture.private_dir(state)


@windows
def test_existing_state_warns_on_windows(tmp_path, capsys):
    state = tmp_path / "capture-ca"
    state.mkdir()
    device_capture.private_dir(state)
    err = capsys.readouterr().err
    assert "not checked on Windows" in err and f'icacls "{state}"' in err


@windows
@pytest.mark.skipif(sys.version_info < (3, 13), reason="mkdir(mode=0o700) sets an ACL from Python 3.13")
def test_new_state_does_not_warn_on_windows(tmp_path, capsys):
    state = tmp_path / "capture-ca"
    device_capture.private_dir(state)
    assert state.is_dir()
    assert capsys.readouterr().err == ""
