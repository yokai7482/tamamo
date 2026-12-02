"""Documentation checks: every relative link and every `page.md#anchor` points to something
that exists, and no tracked text file contains Cyrillic (the project is English only)."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPO_URL = re.compile(r"https://github\.com/[^/]+/tamamo/(?:blob|tree)/main/([^#]*)(?:#(.*))?")
CYRILLIC = re.compile(r"[\u0400-\u04FF]")
SKIP_DIRS = {".git", "__pycache__", "build", "dist", ".venv", "venv", ".pytest_cache"}
TEXT_SUFFIXES = {".md", ".py", ".go", ".yml", ".yaml", ".toml", ".ps1", ".sh", ".txt", ".in", ".cfg", ".json"}

DOCS = sorted([*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md"), *(ROOT / "examples").rglob("*.md"),
               *(ROOT / ".github").rglob("*.md")])


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _text_files() -> list[Path]:
    out = []
    for path in ROOT.rglob("*"):
        if any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts):
            continue
        if path.is_file() and path.suffix in TEXT_SUFFIXES:
            out.append(path)
    return sorted(out)


class Page:
    def __init__(self, path: Path):
        self.path = path
        self.lines = path.read_text(encoding="utf-8").splitlines()
        self.headings: list[str] = []
        prose: list[str] = []
        fence = None
        for line in self.lines:
            stripped = line.strip()
            if fence is None:
                m = re.match(r"(`{3,})", stripped)
                if m:
                    fence = m.group(1)
                    continue
                prose.append(line)
                h = re.match(r"#{1,6}\s+(.*?)\s*$", line)
                if h:
                    self.headings.append(h.group(1))
            elif stripped == fence:
                fence = None
        self.links = [m for line in prose for m in re.findall(r"\]\(([^)\s]+)\)", line)]

    def anchors(self) -> set[str]:
        """GitHub heading ids: lower case, punctuation dropped, spaces become hyphens."""
        seen: dict[str, int] = {}
        out = set()
        for text in self.headings:
            text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
            text = re.sub(r"<[^>]+>", "", text).replace("`", "").replace("*", "")
            slug = re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")
            n = seen.get(slug, 0)
            seen[slug] = n + 1
            out.add(slug if n == 0 else f"{slug}-{n}")
        return out


def _resolve(page: Path, link: str) -> tuple[Path | None, str]:
    repo = REPO_URL.fullmatch(link)
    if repo:
        return ROOT / repo.group(1), repo.group(2) or ""
    if re.match(r"[a-z][a-z0-9+.-]*:", link):
        return None, ""
    target, _, anchor = link.partition("#")
    return (page.resolve() if not target else (page.parent / target).resolve()), anchor


@pytest.mark.parametrize("doc", DOCS, ids=_rel)
def test_links_and_anchors_exist(doc: Path):
    page = Page(doc)
    for link in page.links:
        path, anchor = _resolve(doc, link)
        if path is None:
            continue
        assert path.exists(), f"{_rel(doc)} links to missing {link}"
        if anchor and path.suffix == ".md":
            assert anchor in Page(path).anchors(), f"{_rel(doc)} links to missing anchor {link}"


def test_no_cyrillic_anywhere():
    bad = []
    for path in _text_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if CYRILLIC.search(line):
                bad.append(f"{_rel(path)}:{i}: {line.strip()[:100]}")
    assert not bad, "Cyrillic text found:\n" + "\n".join(bad[:30])
