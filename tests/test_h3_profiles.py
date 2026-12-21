"""scripts/h3_profiles.py: rebuilding single captures (--only) next to the others."""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

pytest.importorskip("aioquic")  # h3_profiles imports h3_capture

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import h3_profiles  # noqa: E402


@pytest.fixture
def out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A copy of native/h3profiles.json; tamamo/profiles.py stays as it is."""
    path = tmp_path / "h3profiles.json"
    shutil.copyfile(ROOT / "native" / "h3profiles.json", path)
    monkeypatch.setattr(h3_profiles, "write_python_list", lambda names: None)
    return path


def run(monkeypatch: pytest.MonkeyPatch, *args: str) -> None:
    monkeypatch.setattr(sys, "argv", ["h3_profiles.py", *args])
    h3_profiles.main()


def test_capture_of_maps_profiles_to_captures():
    assert h3_profiles.capture_of("safari_ios_17_0") == "safari_ios_17.0"
    assert h3_profiles.capture_of("safari_ios_18_0") == "safari_ios_18.0"
    assert h3_profiles.capture_of("safari_ios_17.0") == "safari_ios_17.0"


def test_with_lenders_adds_only_the_captures_that_are_not_written_out():
    assert h3_profiles.with_lenders({"safari_ios_17.0"}) == {"safari_ios_17.0", "cfnetwork_sim_17_18"}
    assert h3_profiles.with_lenders({"safari_ios_18.6"}) == {"safari_ios_18.6", "cfnetwork_sim_18"}
    # the HTTP/3 layer of Safari 18.6 comes from --out, the QUIC of the lender from the logs
    assert h3_profiles.with_lenders({"safari_ios_18.0"}) == {"safari_ios_18.0", "cfnetwork_sim_17_18"}
    # Safari 16.6 lends to the Shortcuts capture, and both are written out
    assert h3_profiles.with_lenders({"cfnetwork_ios_16"}) == {"cfnetwork_ios_16"}
    for lender in h3_profiles.LENDERS:
        assert lender in set(h3_profiles.SAME_STACK.values()) | {c[0] for c in h3_profiles.COMPOSED.values()}


def test_merge_without_captures_writes_the_file_back_unchanged(out, monkeypatch):
    before = json.loads(out.read_text(encoding="utf-8"))
    run(monkeypatch, "--merge", "--out", str(out))
    assert json.loads(out.read_text(encoding="utf-8")) == before


def test_only_needs_merge(out, monkeypatch):
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, "--only", "safari_ios_17.0", "--out", str(out))
    assert exc.value.code == 2


@pytest.mark.parametrize(("name", "absent"), [
    ("safari_ios_17.0", "cfnetwork_sim_17_18, safari_ios_17.0"),
    ("safari_ios_17_0", "cfnetwork_sim_17_18, safari_ios_17.0"),
    # a composed capture: its lender must come from the inputs, Safari 18.6 may come from --out
    ("safari_ios_18.0", "cfnetwork_sim_17_18"),
])
def test_only_refuses_without_the_lender(out, monkeypatch, name, absent):
    before = out.read_bytes()
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, "--merge", "--only", name, "--out", str(out))
    assert str(exc.value).startswith(f"no capture of {absent} in the inputs")
    assert out.read_bytes() == before
