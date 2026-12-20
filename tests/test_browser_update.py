"""scripts/browser_update.py, the steps that rewrite the repository: offline, on copies.

The documentation rules are checked against the current docs, so that a reworded sentence
fails here and not in the next weekly run.
"""
from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import browser_update  # noqa: E402

from tamamo.profiles import ALL_IDENTIFIERS, HTTP3_FINGERPRINTS, Profiles  # noqa: E402


# read before a test points browser_update.ROOT to a copy
_LATEST = {b: f"{b}_{v}" for b, v in browser_update.latest_in_tamamo().items()}


def _next(identifier: str) -> str:
    family, major = identifier.split("_")[:2]
    return f"{family}_{int(major) + 1}"


def _states() -> tuple[dict, dict]:
    """The repository now and after one more release of every browser."""
    latest = dict(_LATEST)
    assert latest["chrome"] == Profiles.LATEST_CHROME and latest["firefox"] == Profiles.LATEST_FIREFOX
    following = {b: _next(n) for b, n in latest.items()}
    new = [n for b, n in following.items() for n in [n] + ([f"{n}_PSK"] if b in browser_update.WITH_PSK else [])]
    before = {"identifiers": list(ALL_IDENTIFIERS), "total": len(ALL_IDENTIFIERS), "h3": len(HTTP3_FINGERPRINTS),
              "latest": latest}
    after = {"identifiers": list(ALL_IDENTIFIERS) + new, "total": len(ALL_IDENTIFIERS) + len(new),
             "h3": len(HTTP3_FINGERPRINTS) + len(new), "latest": following}
    return before, after


def test_every_documentation_rule_matches_the_docs():
    before, after = _states()
    texts = [p.read_text(encoding="utf-8") for p in [ROOT / "README.md", *(ROOT / "docs").glob("*.md")]]
    missing = [(rule, pattern) for rule, pattern, _ in browser_update.doc_rules(before, after)
               if not any(re.search(pattern, t, flags=re.M) for t in texts)]
    assert not missing


def test_update_docs_rewrites_counts_and_the_default(tmp_path, monkeypatch):
    shutil.copy(ROOT / "README.md", tmp_path)
    shutil.copytree(ROOT / "docs", tmp_path / "docs")
    monkeypatch.setattr(browser_update, "ROOT", tmp_path)
    before, after = _states()
    report = browser_update.Report()
    browser_update.update_docs(before, after, report)
    assert not report.problems
    profiles = (tmp_path / "docs" / "profiles.md").read_text(encoding="utf-8")
    assert f"tamamo ships {after['total']} profiles" in profiles
    chrome, old = after["latest"]["chrome"], before["latest"]["chrome"]
    assert f"`{chrome}` (default), `{old}`" in profiles
    assert f"the latest Chrome, `{chrome}`" in (tmp_path / "docs" / "quickstart.md").read_text(encoding="utf-8")
    assert f"`{old}`" not in (tmp_path / "docs" / "custom-tls.md").read_text(encoding="utf-8")
    # the profile list names the new identifiers
    table = profiles[profiles.index("\n## Profile list"):]
    assert f"`{chrome}_PSK` | `windows` |" in table
    assert f"`{after['latest']['firefox']}` | `windows` |" in table
    assert f"`{after['latest']['brave']}_PSK` | `windows` |" in table
    assert f"`{after['latest']['opera']}` | `windows` |" in table
    assert f"`{after['latest']['edge']}`, `edge_latest` (the same as `edge_131`) | `windows` |" in table
    # the newest Edge, Brave and Opera in the tables that name one of each
    for doc in ("profiles.md", "quickstart.md"):
        text = (tmp_path / "docs" / doc).read_text(encoding="utf-8")
        row = re.search(r"\| Edge, Brave,? (?:or|and) Opera \| [^\n]*", text).group(0)
        assert all(f"`{after['latest'][b]}`" in row for b in ("edge", "brave", "opera")), row


def _changelog(tmp_path: Path, monkeypatch) -> Path:
    path = tmp_path / "CHANGELOG.md"
    path.write_text("# Changelog\n\n## [0.3.1] — 2026-12-10\n\n### Added\n- old\n", encoding="utf-8")
    monkeypatch.setattr(browser_update, "ROOT", tmp_path)
    return path


def test_changelog_is_written_once(tmp_path, monkeypatch):
    path = _changelog(tmp_path, monkeypatch)
    before, after = _states()
    chrome = after["latest"]["chrome"]
    rel = {"browser": "chrome", "names": [chrome, f"{chrome}_PSK"], "full": "1.2.3.4", "key": "1.2.3.4", "was": None}
    browser_update.update_changelog([rel], before, after)
    once = path.read_text(encoding="utf-8")
    browser_update.update_changelog([rel], before, after)
    assert path.read_text(encoding="utf-8") == once
    unreleased = once[:once.index("## [0.3.1]")]
    assert f"`{chrome}` and `{chrome}_PSK` profiles, captured from Chrome 1.2.3.4" in unreleased
    assert f'`Profiles.LATEST_CHROME` (the default profile) is `"{chrome}"`' in unreleased
    # a newer build of the same milestone before the release: the bullet names it
    after_first = {**after, "identifiers": after["identifiers"]}
    rel2 = {**rel, "full": "1.2.3.5", "key": "1.2.3.5", "was": "1.2.3.4"}
    browser_update.update_changelog([rel2], after_first, after_first)
    text = path.read_text(encoding="utf-8")
    assert "Chrome 1.2.3.5" in text and "Chrome 1.2.3.4" not in text
    assert "captured again" not in text


def test_profiles_py_backfill_keeps_the_newest(tmp_path, monkeypatch):
    (tmp_path / "tamamo").mkdir()
    shutil.copy(ROOT / "tamamo" / "profiles.py", tmp_path / "tamamo")
    monkeypatch.setattr(browser_update, "ROOT", tmp_path)
    newest = Profiles.LATEST_CHROME
    older = f"chrome_{browser_update._major(newest) - 1}"
    if older in ALL_IDENTIFIERS:
        pytest.skip(f"{older} exists")
    browser_update.update_profiles_py([older, f"{older}_PSK"], browser_update.Report())
    text = (tmp_path / "tamamo" / "profiles.py").read_text(encoding="utf-8")
    assert f'LATEST_CHROME = "{newest}"' in text
    assert f'    {older.upper()} = "{older}"\n' in text
    block = text[text.index(browser_update.BEGIN):text.index(browser_update.END)]
    names = re.findall(r'"(chrome_[^"]+)"', block)
    assert names == sorted(names, key=browser_update._key) and older in names
    # a second run changes nothing
    browser_update.update_profiles_py([older, f"{older}_PSK"], browser_update.Report())
    assert (tmp_path / "tamamo" / "profiles.py").read_text(encoding="utf-8") == text


def test_profiles_py_newer_release_moves_latest(tmp_path, monkeypatch):
    (tmp_path / "tamamo").mkdir()
    shutil.copy(ROOT / "tamamo" / "profiles.py", tmp_path / "tamamo")
    monkeypatch.setattr(browser_update, "ROOT", tmp_path)
    firefox = _next(Profiles.LATEST_FIREFOX)
    browser_update.update_profiles_py([firefox], browser_update.Report())
    text = (tmp_path / "tamamo" / "profiles.py").read_text(encoding="utf-8")
    assert f'LATEST_FIREFOX = "{firefox}"' in text
    assert f'LATEST_CHROME = "{Profiles.LATEST_CHROME}"' in text
    assert text.count(f'{firefox.upper()} = "{firefox}"') == 1
