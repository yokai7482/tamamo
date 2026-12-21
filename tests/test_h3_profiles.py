"""scripts/h3_profiles.py: rebuilding single captures (--only) next to the others."""
from __future__ import annotations

import copy
import json
import os
import re
import stat
import sys
from pathlib import Path

import pytest

pytest.importorskip("aioquic")  # h3_profiles imports h3_capture

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import h3_profiles  # noqa: E402

STORED_TEXT = (ROOT / "native" / "h3profiles.json").read_text(encoding="utf-8")
STORED = json.loads(STORED_TEXT)


BEGIN, END = "# --- HTTP3_FINGERPRINTS begin ---\n", "# --- HTTP3_FINGERPRINTS end ---"


@pytest.fixture
def profiles_py(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A copy of tamamo/profiles.py, which the script writes instead of the real one,
    with HTTP3_FINGERPRINTS empty: what is in it was written by the run."""
    path = tmp_path / "profiles.py"
    text = (ROOT / "tamamo" / "profiles.py").read_text(encoding="utf-8")
    path.write_text(h3_profiles.python_list_text(text, []), encoding="utf-8", newline="\n")
    monkeypatch.setattr(h3_profiles, "PROFILES_PY", path)
    return path


def fingerprints(path: Path) -> list[str]:
    """The names in HTTP3_FINGERPRINTS of a profiles.py."""
    block = path.read_text(encoding="utf-8").split(BEGIN)[1].split(END)[0]
    return sorted(re.findall(r'"([^"]+)"', block))


@pytest.fixture
def out(tmp_path: Path, profiles_py: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A copy of native/h3profiles.json, which is the default --out of the runs."""
    path = tmp_path / "h3profiles.json"
    path.write_text(STORED_TEXT, encoding="utf-8", newline="\n")
    monkeypatch.setattr(h3_profiles, "DEFAULT_OUT", path)
    return path


class Logs:
    """What --device logs give: capture name -> its entry as build() makes it. The logs
    are not read; files records the order they are read in."""

    def __init__(self) -> None:
        self.entries: dict[str, dict] = {}
        self.files: list[str] = []

    def device_caps(self, files: list[str], peer: str | None) -> dict[str, list[dict]]:
        self.files = list(files)
        return {name: [{}] for name in self.entries}

    def build(self, caps: list[dict], name: str, device: bool = False) -> dict:
        return copy.deepcopy(self.entries[name])


@pytest.fixture
def logs(monkeypatch: pytest.MonkeyPatch) -> Logs:
    stub = Logs()
    monkeypatch.setattr(h3_profiles, "device_caps", stub.device_caps)
    monkeypatch.setattr(h3_profiles, "build", stub.build)
    return stub


def run(monkeypatch: pytest.MonkeyPatch, *args: str) -> None:
    monkeypatch.setattr(sys, "argv", ["h3_profiles.py", *args])
    h3_profiles.main()


def built(name: str, **quic) -> dict:
    """The stored entry of a capture as a build from its logs makes it: without what it
    takes from another capture (the note, the rotation of a SAME_STACK capture)."""
    entry = copy.deepcopy(STORED["captures"][name])
    if "transport parameter rotation" in entry.pop("note", ""):
        entry["quic"].pop("rotate_transport_parameters")
        entry["quic"]["shuffle_transport_parameters"] = True
    entry["quic"].update(quic)
    return entry


def lender(quic_of: str, h3_of: str, **quic) -> dict:
    """A URLSession capture (LENDERS) with the QUIC layer of one stored capture."""
    entry = {"source": {"version": "0"}, "quic": copy.deepcopy(STORED["captures"][quic_of]["quic"]),
             "h3": copy.deepcopy(STORED["captures"][h3_of]["h3"])}
    entry["quic"].update(quic)
    return entry


def other_hello(name: str) -> str:
    hello = STORED["captures"][name]["quic"]["client_hello"]
    return hello[:-1] + ("1" if hello[-1] == "0" else "0")


def written(out: Path, name: str) -> dict:
    """The --out file as it should be: the stored one with the new entry of name."""
    expected = copy.deepcopy(STORED)
    expected["captures"][name] = json.loads(out.read_text(encoding="utf-8"))["captures"][name]
    return expected


def dump(doc: dict) -> str:
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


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


def test_dependants_are_the_captures_that_take_from_one():
    assert h3_profiles.dependants("safari_ios_16.6") == ["cfnetwork_ios_16"]
    assert h3_profiles.dependants("safari_ios_18.6") == ["safari_ios_18.0"]
    assert h3_profiles.dependants("cfnetwork_sim_17_18") == ["safari_ios_17.0", "safari_ios_18.0"]
    assert h3_profiles.dependants("safari_ios_27.2") == []


def test_merge_without_captures_writes_the_file_back_unchanged(out, monkeypatch, profiles_py):
    before = json.loads(out.read_text(encoding="utf-8"))
    run(monkeypatch, "--merge", "--out", str(out))
    assert json.loads(out.read_text(encoding="utf-8")) == before
    assert fingerprints(profiles_py) == sorted(before["profiles"])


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


def test_only_changes_only_the_named_capture(out, monkeypatch, capsys, logs, profiles_py):
    # the lender's QUIC differs from the stored one, which Safari 18.0 takes (COMPOSED):
    # a full run would change Safari 18.0 as well
    logs.entries["safari_ios_17.0"] = built("safari_ios_17.0", client_hello=other_hello("safari_ios_17.0"))
    logs.entries["cfnetwork_sim_17_18"] = lender("safari_ios_18.0", "safari_ios_17.0",
                                                 client_hello=other_hello("safari_ios_18.0"))
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--only", "safari_ios_17_0", "--out", str(out))
    text = out.read_text(encoding="utf-8")
    assert text == dump(written(out, "safari_ios_17.0"))
    entry = json.loads(text)["captures"]["safari_ios_17.0"]
    stored = copy.deepcopy(STORED["captures"]["safari_ios_17.0"])
    stored["quic"]["client_hello"] = other_hello("safari_ios_17.0")
    assert entry == stored  # with the lender's rotation and the note that says so
    assert json.loads(text)["profiles"] == STORED["profiles"]
    assert fingerprints(profiles_py) == sorted(STORED["profiles"])
    stdout, stderr = capsys.readouterr()
    assert "safari_ios_17.0: changed quic.client_hello (profiles safari_ios_17_0)\n" in stdout
    assert "safari_ios_18.0 takes from cfnetwork_sim_17_18, which this run rebuilds: add --only safari_ios_18.0" \
        in stderr
    assert "this rebuild would also change the captures: safari_ios_18.0\n" in stderr


def test_only_names_the_composed_capture_that_takes_from_it(out, monkeypatch, capsys, logs):
    entry = built("safari_ios_18.6")
    entry["h3"]["grease_frame_max_len"] += 1
    logs.entries["safari_ios_18.6"] = entry
    logs.entries["cfnetwork_sim_18"] = lender("safari_ios_18.6", "safari_ios_18.6")
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--only", "safari_ios_18.6", "--out", str(out))
    assert out.read_text(encoding="utf-8") == dump(written(out, "safari_ios_18.6"))
    stdout, stderr = capsys.readouterr()
    assert "safari_ios_18.6: changed h3.grease_frame_max_len (profiles safari_ios_18_5)\n" in stdout
    assert "safari_ios_18.0 takes from safari_ios_18.6, which this run rebuilds: add --only safari_ios_18.0" \
        in stderr
    assert "this rebuild would also change the captures: safari_ios_18.0\n" in stderr


def _ip_address_hello(name: str) -> str:
    """The JA4 of a ClientHello sent to an IP address: no server_name, one extension less."""
    ja4 = STORED["captures"][name]["quic"]["ja4"]
    return f"{ja4[:3]}i{ja4[4:6]}{int(ja4[6:8]) - 1:02d}{ja4[8:]}"


def test_only_names_the_same_stack_capture_that_takes_from_it(out, monkeypatch, capsys, logs):
    # the stored Shortcuts capture already has Safari 16.6's ClientHello: nothing in it
    # changes, though it would take the new one
    hello = other_hello("safari_ios_16.6")
    logs.entries["safari_ios_16.6"] = built("safari_ios_16.6", client_hello=hello)
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--only", "safari_ios_16.6", "--out", str(out))
    assert out.read_text(encoding="utf-8") == dump(written(out, "safari_ios_16.6"))
    stdout, stderr = capsys.readouterr()
    assert "safari_ios_16.6: changed quic.client_hello (profiles safari_ios_16_0, safari_ios_16_7)\n" in stdout
    assert "cfnetwork_ios_16 takes from safari_ios_16.6, which this run rebuilds: add --only cfnetwork_ios_16" \
        in stderr
    # named too, it takes the new ClientHello
    capsys.readouterr()
    logs.entries["cfnetwork_ios_16"] = built("cfnetwork_ios_16", ja4=_ip_address_hello("cfnetwork_ios_16"))
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--only", "safari_ios_16.6",
        "--only", "cfnetwork_ios_16", "--out", str(out))
    captures = json.loads(out.read_text(encoding="utf-8"))["captures"]
    assert captures["cfnetwork_ios_16"]["quic"]["client_hello"] == hello
    assert captures["cfnetwork_ios_16"]["note"] == STORED["captures"]["cfnetwork_ios_16"]["note"]
    stdout, stderr = capsys.readouterr()
    assert "cfnetwork_ios_16: changed quic.client_hello (profiles cfnetwork_ios_16_7)\n" in stdout
    assert "takes from" not in stderr


def test_only_keeps_the_profiles_of_the_other_captures(out, monkeypatch, capsys, logs, profiles_py):
    # tamamo has gained chrome_116, and the tables have changed for a capture not named:
    # neither is written, both are reported; the profiles of the named capture follow the tables
    known = h3_profiles.known_profiles()
    monkeypatch.setattr(h3_profiles, "known_profiles", lambda: known | {"chrome_116", "safari_ios_17_9"})
    monkeypatch.setitem(h3_profiles.PROFILE_SOURCES, "safari_ios_26_7", ("safari_ios_26.6", "another relation"))
    monkeypatch.setitem(h3_profiles.PROFILE_SOURCES, "safari_ios_17_9", ("safari_ios_17.0", "a new profile"))
    monkeypatch.setitem(h3_profiles.PROFILE_SOURCES, "safari_ios_17_0", ("safari_ios_17.0", "another relation"))
    logs.entries["safari_ios_17.0"] = built("safari_ios_17.0")
    logs.entries["cfnetwork_sim_17_18"] = lender("safari_ios_18.0", "safari_ios_17.0")
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--only", "safari_ios_17_0", "--out", str(out))
    expected = copy.deepcopy(STORED)
    expected["profiles"]["safari_ios_17_0"]["relation"] = "another relation"
    expected["profiles"]["safari_ios_17_9"] = {"capture": "safari_ios_17.0", "relation": "a new profile"}
    assert out.read_text(encoding="utf-8") == dump(expected)
    assert fingerprints(profiles_py) == sorted(expected["profiles"])
    stdout, stderr = capsys.readouterr()
    assert "safari_ios_17.0: unchanged (profiles safari_ios_17_0, safari_ios_17_9)\n" in stdout
    assert "profiles: safari_ios_17_0 (changed), safari_ios_17_9 (added)\n" in stdout
    assert "would also change the profiles (PROFILE_SOURCES, the native profile lists): " \
           "chrome_116 (added), safari_ios_26_7 (changed)\n" in stderr


@pytest.mark.parametrize(("name", "use"), [
    ("cfnetwork_sim_18", "use --only safari_ios_18.6"),
    ("cfnetwork_sim_17_18", "use --only safari_ios_17.0 or --only safari_ios_18.0"),
])
def test_only_refuses_a_lender(out, monkeypatch, capsys, logs, name, use):
    logs.entries[name] = lender("safari_ios_18.6", "safari_ios_18.6")
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, "--device", "capture.jsonl", "--merge", "--only", name, "--out", str(out))
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert f"--only {name}: {name} is not written out, it lends to" in err
    assert f"(LENDERS): {use}\n" in err
    assert out.read_text(encoding="utf-8") == STORED_TEXT


@pytest.mark.parametrize(("name", "hint"), [
    ("Safari_iOS_17_0", " (did you mean safari_ios_17_0"),
    ("safari_ios_17", " (did you mean safari_ios_17"),
    ("no_such_client", "\n"),
])
def test_only_refuses_an_unknown_name(out, monkeypatch, capsys, name, hint):
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, "--merge", "--only", name, "--out", str(out))
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert f"--only {name}: no capture or profile of that name{hint}" in err
    assert out.read_text(encoding="utf-8") == STORED_TEXT


def test_only_knows_the_captures_in_the_folder(out, monkeypatch, tmp_path):
    folder = tmp_path / "captures"
    folder.mkdir()
    (folder / "chrome_999_1.json").write_text('{"ok": false}', encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, str(folder), "--merge", "--only", "chrome_999", "--out", str(out))
    assert str(exc.value).startswith("no capture of chrome_999 in the inputs")


def test_only_needs_the_written_out_capture_it_takes_from(out, monkeypatch, logs):
    # Safari 18.0 takes its HTTP/3 layer from Safari 18.6, which --out lacks: the logs may
    # have it, but it is not built unless named
    doc = copy.deepcopy(STORED)
    del doc["captures"]["safari_ios_18.6"]
    out.write_text(dump(doc), encoding="utf-8", newline="\n")
    logs.entries["cfnetwork_sim_17_18"] = lender("safari_ios_18.0", "safari_ios_17.0")
    logs.entries["safari_ios_18.6"] = built("safari_ios_18.6")
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, "--device", "capture.jsonl", "--merge", "--only", "safari_ios_18_0", "--out", str(out))
    assert str(exc.value) == f"safari_ios_18.0 takes from safari_ios_18.6, which is not in {out}: " \
                             "add --only safari_ios_18.6"


def test_only_adds_a_new_capture_and_its_profiles(out, monkeypatch, capsys, logs, profiles_py):
    doc = copy.deepcopy(STORED)
    del doc["captures"]["safari_ios_27.2"]
    doc["profiles"] = {p: e for p, e in doc["profiles"].items() if e["capture"] != "safari_ios_27.2"}
    out.write_text(dump(doc), encoding="utf-8", newline="\n")
    logs.entries["safari_ios_27.2"] = built("safari_ios_27.2")
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--only", "safari_ios_27_2", "--out", str(out))
    assert out.read_text(encoding="utf-8") == STORED_TEXT
    assert fingerprints(profiles_py) == sorted(STORED["profiles"])
    stdout = capsys.readouterr().out
    assert "safari_ios_27.2: added (profiles chrome_ios_27_2, safari_ios_27_2)\n" in stdout
    assert "profiles: chrome_ios_27_2 (added), safari_ios_27_2 (added)\n" in stdout


def test_only_says_what_was_not_built(out, monkeypatch, capsys, logs):
    # a composed capture whose source lacks its part is not made
    doc = copy.deepcopy(STORED)
    doc["captures"]["safari_ios_18.6"]["h3"] = {}
    out.write_text(dump(doc), encoding="utf-8", newline="\n")
    logs.entries["cfnetwork_sim_17_18"] = lender("safari_ios_18.0", "safari_ios_17.0")
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--only", "safari_ios_18.0", "--out", str(out))
    assert out.read_text(encoding="utf-8") == dump(doc)
    assert f"safari_ios_18.0: not built, kept as in {out} (profiles safari_ios_18_0)\n" in capsys.readouterr().out


def test_only_names_the_profiles_of_a_capture(out, monkeypatch, capsys, logs):
    logs.entries["safari_ios_26.6"] = built("safari_ios_26.6")
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--only", "safari_ios_26_7", "--out", str(out))
    assert out.read_text(encoding="utf-8") == STORED_TEXT
    stdout, stderr = capsys.readouterr()
    assert "safari_ios_26.6: unchanged (profiles chrome_ios_26_7, safari_ios_26_0, safari_ios_26_7)\n" in stdout
    assert stderr == ""


def test_device_logs_are_read_in_the_order_of_their_names(out, monkeypatch, tmp_path, logs):
    monkeypatch.chdir(tmp_path)
    run(monkeypatch, "--device", "b/capture-1.jsonl", "--device", str(tmp_path / "a" / "capture-1.jsonl"),
        "--device", str(tmp_path / "c" / "capture-0.jsonl"), "--merge", "--out", str(out))
    assert [Path(f).resolve() for f in logs.files] == [(tmp_path / d / f).resolve() for d, f in (
        ("c", "capture-0.jsonl"), ("a", "capture-1.jsonl"), ("b", "capture-1.jsonl"))]


def test_device_logs_are_read_once_however_they_are_given(out, monkeypatch, tmp_path, logs):
    # the names sort regardless of case, and a log given twice is read once: otherwise
    # its connections count twice (and the "one capture" note goes)
    folder = tmp_path / "logs"
    folder.mkdir()
    later, earlier = folder / "Capture-1.jsonl", folder / "capture-0.jsonl"
    later.write_text("", encoding="utf-8")
    earlier.write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    given = [str(later), str(Path("logs") / later.name), str(earlier), str(earlier)]
    if (folder / "CAPTURE-1.JSONL").exists():  # a file system that ignores case (Windows, macOS)
        given.append(str(folder / "CAPTURE-1.JSONL"))
        if os.name == "nt":
            given.append(str(later)[0].swapcase() + str(later)[1:])  # d:\... for D:\...
    run(monkeypatch, *[a for f in given for a in ("--device", f)], "--merge", "--out", str(out))
    # one path of each file: on macOS resolve() keeps the case as typed
    assert len(logs.files) == 2
    assert os.path.samefile(logs.files[0], earlier) and os.path.samefile(logs.files[1], later)


def test_a_device_log_through_a_link_is_read_once(out, monkeypatch, tmp_path, logs):
    log = tmp_path / "capture-0.jsonl"
    log.write_text("", encoding="utf-8")
    link = tmp_path / "linked.jsonl"
    try:
        os.link(log, link)
    except OSError as e:
        pytest.skip(f"no hardlink here: {e}")
    run(monkeypatch, "--device", str(log), "--device", str(link), "--merge", "--out", str(out))
    assert len(logs.files) == 1


def test_a_read_only_file_stops_before_anything_is_written(out, monkeypatch, tmp_path, logs, profiles_py):
    # os.replace cannot replace it on Windows, and its temporary copy would be left
    before = profiles_py.read_bytes()
    profiles_py.chmod(stat.S_IREAD)
    try:
        logs.entries["safari_ios_27.2"] = built("safari_ios_27.2", client_hello=other_hello("safari_ios_27.2"))
        with pytest.raises(SystemExit, match="read-only; nothing written"):
            run(monkeypatch, "--device", "capture.jsonl", "--merge", "--out", str(out))
    finally:
        profiles_py.chmod(stat.S_IREAD | stat.S_IWRITE)
    assert out.read_text(encoding="utf-8") == STORED_TEXT
    assert profiles_py.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["h3profiles.json", "profiles.py"]


def test_an_out_through_a_link_writes_the_files_themselves(out, monkeypatch, tmp_path, logs, profiles_py):
    # a link to the default --out is the default: both files change, and the link stays
    fingerprints_before = fingerprints(profiles_py)
    link = tmp_path / "link.json"
    try:
        link.symlink_to(out)
    except OSError as e:
        pytest.skip(f"no symlink here: {e}")
    logs.entries["safari_ios_27.2"] = built("safari_ios_27.2", client_hello=other_hello("safari_ios_27.2"))
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--out", str(link))
    assert link.is_symlink()
    captures = json.loads(out.read_text(encoding="utf-8"))["captures"]
    assert captures["safari_ios_27.2"]["quic"]["client_hello"] == other_hello("safari_ios_27.2")
    assert fingerprints(profiles_py) != fingerprints_before


def test_an_out_hard_linked_to_the_default_writes_the_default(out, monkeypatch, tmp_path, logs, profiles_py,
                                                             capsys):
    # the default under another name: the default file gets the captures, as profiles.py
    # does, so that the two do not drift apart
    fingerprints_before = fingerprints(profiles_py)
    link = tmp_path / "hard.json"
    try:
        os.link(out, link)
    except OSError as e:
        pytest.skip(f"no hardlink here: {e}")
    logs.entries["safari_ios_27.2"] = built("safari_ios_27.2", client_hello=other_hello("safari_ios_27.2"))
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--out", str(link))
    captures = json.loads(out.read_text(encoding="utf-8"))["captures"]
    assert captures["safari_ios_27.2"]["quic"]["client_hello"] == other_hello("safari_ios_27.2")
    assert fingerprints(profiles_py) != fingerprints_before
    # the summary names the file written, not the link, which keeps its old contents
    assert capsys.readouterr().out.splitlines()[-1].startswith(f"{out}: ")


def test_a_volume_without_file_ids_compares_the_paths(out, monkeypatch, tmp_path):
    # a file system that reports st_ino 0 for every file: another file there is not the
    # default, which samefile alone would say
    trial = tmp_path / "trial.json"
    trial.write_text(STORED_TEXT, encoding="utf-8", newline="\n")
    real_stat = os.stat

    def no_ids(path, *args, **kwargs):
        st = real_stat(path, *args, **kwargs)
        return os.stat_result((st.st_mode, 0, st.st_dev, st.st_nlink, st.st_uid, st.st_gid, st.st_size,
                               int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))

    monkeypatch.setattr(os, "stat", no_ids)
    assert not h3_profiles.same_file(trial, out)
    assert h3_profiles.same_file(tmp_path / "." / out.name, out)


def test_a_directory_that_cannot_be_written_stops_with_its_reason(out, monkeypatch, tmp_path, logs, profiles_py):
    before = profiles_py.read_bytes()

    def refuse(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(h3_profiles.tempfile, "mkstemp", refuse)
    logs.entries["safari_ios_27.2"] = built("safari_ios_27.2", client_hello=other_hello("safari_ios_27.2"))
    with pytest.raises(SystemExit, match="Permission denied; nothing written$") as exc:
        run(monkeypatch, "--device", "capture.jsonl", "--merge", "--out", str(out))
    assert str(exc.value).startswith(f"{out.resolve()}: ")  # the first file it tried
    assert out.read_text(encoding="utf-8") == STORED_TEXT
    assert profiles_py.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["h3profiles.json", "profiles.py"]


def test_docs_name_the_urlsession_captures_that_are_not_written():
    # only the Simulator command-line captures (LENDERS) are left out of the file; the
    # Shortcuts URLSession captures from phones are written and can be named with --only
    text = (ROOT / "docs" / "development.md").read_text(encoding="utf-8")
    paragraph = next(p for p in text.split("\n\n") if "cannot be named with `--only`" in p)
    assert set(re.findall(r"`(cfnetwork_sim_\w+)`", paragraph)) == set(h3_profiles.LENDERS)
    written = sorted(n for n in h3_profiles.APPLE_CLIENTS
                     if n.startswith("cfnetwork_") and n not in h3_profiles.LENDERS)
    assert written and all(n in STORED["captures"] for n in written)
    assert "URLSession captures are not written" not in paragraph
    assert "Shortcuts URLSession captures from phones, such as `cfnetwork_ios_16`, are written" in paragraph


def test_only_names_a_shortcuts_urlsession_capture(out, monkeypatch, capsys, logs):
    logs.entries["cfnetwork_ios_26"] = built("cfnetwork_ios_26")
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--only", "cfnetwork_ios_26", "--out", str(out))
    assert out.read_text(encoding="utf-8") == STORED_TEXT
    assert "cfnetwork_ios_26: unchanged (profiles cfnetwork_ios_26_7)\n" in capsys.readouterr().out


def test_another_out_leaves_profiles_py_alone(out, monkeypatch, capsys, tmp_path, profiles_py):
    trial = tmp_path / "trial.json"
    trial.write_text(STORED_TEXT, encoding="utf-8", newline="\n")
    before = profiles_py.read_bytes()
    run(monkeypatch, "--merge", "--out", str(trial))
    assert trial.read_text(encoding="utf-8") == STORED_TEXT
    assert profiles_py.read_bytes() == before
    assert capsys.readouterr().out.startswith(
        f"HTTP3_FINGERPRINTS not written to {profiles_py}: --out is not the default {out}\n")
    # the default, given another way, is the default
    monkeypatch.chdir(tmp_path)
    run(monkeypatch, "--merge", "--out", out.name)
    assert fingerprints(profiles_py) == sorted(STORED["profiles"])
    assert "HTTP3_FINGERPRINTS not written" not in capsys.readouterr().out


@pytest.mark.parametrize("broken", [
    lambda text: text.replace(BEGIN, BEGIN + BEGIN),  # two begin lines
    lambda text: text.replace(END, ""),  # no end line
    lambda text: text.replace(BEGIN, "").replace(END, END + "\n" + BEGIN),  # end before begin
])
def test_broken_markers_stop_before_anything_is_written(out, monkeypatch, logs, profiles_py, broken):
    profiles_py.write_text(broken(profiles_py.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
    before = profiles_py.read_bytes()
    logs.entries["safari_ios_27.2"] = built("safari_ios_27.2", client_hello=other_hello("safari_ios_27.2"))
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, "--device", "capture.jsonl", "--merge", "--out", str(out))
    assert str(exc.value).startswith(f"{profiles_py}: HTTP3_FINGERPRINTS needs one line ")
    assert str(exc.value).endswith("; nothing written")
    assert out.read_text(encoding="utf-8") == STORED_TEXT
    assert profiles_py.read_bytes() == before


@pytest.mark.parametrize("failing", ["out", "profiles_py"])
def test_a_failed_write_leaves_both_files(out, monkeypatch, tmp_path, logs, profiles_py, failing):
    # an editor that holds tamamo/profiles.py, say: neither file changes, and no
    # temporary file is left
    target = {"out": out, "profiles_py": profiles_py}[failing]
    before = profiles_py.read_bytes()
    replace = os.replace

    def held(src, dst):
        if Path(dst) == target:
            raise PermissionError(13, "held by another process", str(dst))
        replace(src, dst)

    monkeypatch.setattr(os, "replace", held)
    logs.entries["safari_ios_27.2"] = built("safari_ios_27.2", client_hello=other_hello("safari_ios_27.2"))
    with pytest.raises(SystemExit, match="held by another process; nothing written") as exc:
        run(monkeypatch, "--device", "capture.jsonl", "--merge", "--out", str(out))
    assert str(exc.value).startswith(f"{target.resolve()}: ")
    assert out.read_text(encoding="utf-8") == STORED_TEXT
    assert profiles_py.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["h3profiles.json", "profiles.py"]


def test_a_temporary_file_that_cannot_be_removed_is_named(out, monkeypatch, tmp_path, logs, profiles_py, capsys):
    # the write fails and a temporary file cannot be removed either: the message still
    # says that nothing was written, and that a file named above is left
    before = profiles_py.read_bytes()
    replace, unlink = os.replace, os.unlink

    def held(src, dst):
        if Path(dst) == profiles_py:
            raise PermissionError(13, "held by another process", str(dst))
        replace(src, dst)

    def stuck(path, *args, **kwargs):
        if Path(path) not in (out, profiles_py):
            raise PermissionError(13, "in use", str(path))
        unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "replace", held)
    monkeypatch.setattr(os, "unlink", stuck)
    logs.entries["safari_ios_27.2"] = built("safari_ios_27.2", client_hello=other_hello("safari_ios_27.2"))
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, "--device", "capture.jsonl", "--merge", "--out", str(out))
    assert str(exc.value).endswith(
        "held by another process; nothing written (a temporary file named above is left)")
    assert out.read_text(encoding="utf-8") == STORED_TEXT
    assert profiles_py.read_bytes() == before
    left = [p for p in tmp_path.iterdir() if p.name not in ("h3profiles.json", "profiles.py")]
    assert left
    err = capsys.readouterr().err
    for temp in left:
        assert f"{temp}: could not remove the temporary file: " in err


def test_a_failed_rollback_raises_the_first_error(out, monkeypatch, tmp_path, logs, profiles_py, capsys):
    # profiles.py cannot be replaced, and the JSON, replaced already, cannot get its old
    # contents back: not "nothing written", but the error itself, and what is left
    replace = os.replace

    def held(src, dst):
        if Path(dst) == profiles_py.resolve():
            raise PermissionError(13, "held by another process", str(dst))
        replace(src, dst)

    def cannot_put_back(self, data):
        raise PermissionError(13, "read-only now", str(self))

    monkeypatch.setattr(os, "replace", held)
    monkeypatch.setattr(Path, "write_bytes", cannot_put_back)
    logs.entries["safari_ios_27.2"] = built("safari_ios_27.2", client_hello=other_hello("safari_ios_27.2"))
    with pytest.raises(PermissionError, match="held by another process"):
        run(monkeypatch, "--device", "capture.jsonl", "--merge", "--out", str(out))
    assert f"{out.resolve()}: could not put the old contents back" in capsys.readouterr().err


def test_an_interrupt_during_the_write_leaves_both_files(out, monkeypatch, tmp_path, logs, profiles_py):
    # Ctrl+C between the two replaces: the JSON gets its old contents back, and the
    # interrupt goes on (it is not turned into an exit)
    before = profiles_py.read_bytes()
    replace = os.replace

    def interrupted(src, dst):
        if Path(dst) == profiles_py.resolve():
            raise KeyboardInterrupt
        replace(src, dst)

    monkeypatch.setattr(os, "replace", interrupted)
    logs.entries["safari_ios_27.2"] = built("safari_ios_27.2", client_hello=other_hello("safari_ios_27.2"))
    with pytest.raises(KeyboardInterrupt):
        run(monkeypatch, "--device", "capture.jsonl", "--merge", "--out", str(out))
    assert out.read_text(encoding="utf-8") == STORED_TEXT
    assert profiles_py.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["h3profiles.json", "profiles.py"]


def test_only_names_each_option_when_a_capture_is_absent(out, monkeypatch):
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, "--merge", "--only", "safari_ios_17.0", "--only", "safari_ios_16.6", "--out", str(out))
    assert str(exc.value) == ("no capture of cfnetwork_sim_17_18, safari_ios_16.6, safari_ios_17.0 in the inputs "
                              "(--only safari_ios_17.0 --only safari_ios_16.6 builds "
                              "cfnetwork_sim_17_18, safari_ios_16.6, safari_ios_17.0)")


def test_only_lists_the_profiles_it_does_not_write(out, monkeypatch, capsys, logs):
    # chrome_116 is new in tamamo and its capture is in the file: a run without --only
    # writes it, this one does not, and says so
    logs.entries["safari_ios_17.0"] = built("safari_ios_17.0")
    logs.entries["cfnetwork_sim_17_18"] = lender("safari_ios_18.0", "safari_ios_17.0")
    args = ("--device", "capture.jsonl", "--merge", "--only", "safari_ios_17_0", "--out", str(out))
    run(monkeypatch, *args)
    assert capsys.readouterr().out.endswith("; not written under --only: -\n")
    known = h3_profiles.known_profiles()
    monkeypatch.setattr(h3_profiles, "known_profiles", lambda: known | {"chrome_116"})
    run(monkeypatch, *args)
    assert "chrome_116" not in json.loads(out.read_text(encoding="utf-8"))["profiles"]
    assert capsys.readouterr().out.endswith("; not written under --only: chrome_116\n")


@pytest.mark.parametrize(("name", "quic", "message"), [
    # the Shortcuts capture rotates its parameters itself; it was sent to an IP address
    ("cfnetwork_ios_16", {"ja4": _ip_address_hello("cfnetwork_ios_16")},
     "cfnetwork_ios_16 takes its ClientHello with server_name (captured to an IP address) from safari_ios_16.6"),
    ("safari_ios_17.0", {}, "safari_ios_17.0 takes its transport parameter rotation from cfnetwork_sim_17_18"),
    ("safari_ios_17.0", {"ja4": _ip_address_hello("safari_ios_17.0")},
     "safari_ios_17.0 takes its transport parameter rotation and ClientHello with server_name (captured to an IP "
     "address) from cfnetwork_sim_17_18"),
])
def test_a_full_run_names_what_a_capture_takes_from_a_missing_one(out, monkeypatch, logs, name, quic, message):
    logs.entries[name] = built(name, **quic)
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, "--device", "capture.jsonl", "--out", str(out))
    assert str(exc.value).startswith(f"{message} (SAME_STACK), which is not in the inputs")
    assert out.read_text(encoding="utf-8") == STORED_TEXT


def test_a_full_run_does_not_need_a_capture_that_nothing_is_taken_from(out, monkeypatch, logs):
    # its own connections rotate the parameters, and its ClientHello has server_name
    logs.entries["cfnetwork_ios_16"] = copy.deepcopy(STORED["captures"]["cfnetwork_ios_16"])
    run(monkeypatch, "--device", "capture.jsonl", "--out", str(out))
    assert list(json.loads(out.read_text(encoding="utf-8"))["captures"]) == ["cfnetwork_ios_16"]


def test_with_lenders_follows_a_lender_that_takes_from_a_lender(monkeypatch):
    monkeypatch.setitem(h3_profiles.SAME_STACK, "cfnetwork_sim_18", "cfnetwork_sim_17_18")
    assert h3_profiles.with_lenders({"safari_ios_18.6"}) == {"safari_ios_18.6", "cfnetwork_sim_18",
                                                             "cfnetwork_sim_17_18"}


def test_taking_order_puts_each_capture_after_its_sources(monkeypatch):
    order = h3_profiles.taking_order()
    assert sorted(order) == sorted(set(h3_profiles.SAME_STACK) | set(h3_profiles.COMPOSED))
    for name in order:
        for src in h3_profiles.takes_from(name):
            assert src not in order or order.index(src) < order.index(name)
    # Safari 18.0 takes the HTTP/3 layer of Safari 18.6, which takes from cfnetwork_sim_18
    assert order.index("safari_ios_18.6") < order.index("safari_ios_18.0")
    monkeypatch.setitem(h3_profiles.SAME_STACK, "safari_ios_18.6", "safari_ios_18.0")
    with pytest.raises(ValueError, match="take in a circle: safari_ios_18.0 -> safari_ios_18.6 -> safari_ios_18.0"):
        h3_profiles.taking_order()


def test_a_chain_is_built_from_finished_entries(out, monkeypatch, logs):
    # a composed capture that takes from another composed one, listed before it: it
    # gets the QUIC layer that Safari 18.0 has after this run, not the one in --out
    source = h3_profiles.COMPOSED["safari_ios_18.0"][2]
    # a name that sorts before its source: the tables' order alone would build it first
    chained = {"safari_ios_10.0_copy": ("safari_ios_18.0", "safari_ios_18.0", source), **h3_profiles.COMPOSED}
    monkeypatch.setattr(h3_profiles, "COMPOSED", chained)
    hello = other_hello("safari_ios_18.0")
    logs.entries["cfnetwork_sim_17_18"] = lender("safari_ios_18.0", "safari_ios_17.0", client_hello=hello)
    run(monkeypatch, "--device", "capture.jsonl", "--merge", "--out", str(out))
    captures = json.loads(out.read_text(encoding="utf-8"))["captures"]
    assert captures["safari_ios_18.0"]["quic"]["client_hello"] == hello
    assert captures["safari_ios_10.0_copy"]["quic"] == captures["safari_ios_18.0"]["quic"]
