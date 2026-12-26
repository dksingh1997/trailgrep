"""Shared helpers for the `test_docs_site_*.py` files. This module holds no tests.

The tests in those files cover the pages listed by `own_pages()`: the entry page, the
ingestion and detections guide pages named in `PLANNED`, and everything under triage,
dashboards, operations and the API section with its generated reference. Other pages in
`ingestion/` and `detections/` (the source catalog, sinks, rule packs and pages added
later by someone else) are left to `tests/docs/test_docs_examples.py`, which covers what
every page of the site shares: front matter, links, query blocks and YAML blocks.
"""

import os
import re
import sys
from typing import Dict, Iterator, List, Optional, Tuple

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SITE = os.path.join(ROOT, "docs", "site")
SRC = os.path.join(ROOT, "src")
for _path in (SRC, HERE):
    if _path not in sys.path:
        sys.path.insert(0, _path)

# Folders whose every page (at any depth) is covered.
WHOLE_FOLDERS = ("triage", "dashboards", "operations", "api", "reports", "compliance",
                 "respond")
# Folders shared with other authors: only the pages named in PLANNED are covered.
NAMED_ONLY = ("ingestion", "detections")
# The pages the documentation plan names. A test fails when one of them is missing.
PLANNED = {
    "ingestion": ("index", "connections", "index-rules", "formats", "timestamps", "backfill",
                  "http-push", "api-pull", "replay", "index-profiles", "custom-sources",
                  "troubleshooting", "source-health"),
    "detections": ("index", "writing-rules", "rule-types", "testing-rules",
                   "tuning-and-exceptions", "staging-and-promotion",
                   "streaming-and-scheduled", "deduplication", "attack-coverage",
                   "detection-as-code", "rule-health"),
    "triage": ("index", "alerts", "cases", "entities"),
    "dashboards": ("index", "building", "panels"),
    "operations": ("index", "configuration", "health", "usage-and-cost",
                   "retention-and-deletion", "capacity-planning", "backup-and-restore",
                   "upgrading", "security-hardening"),
    "api": ("index", "authentication", "errors", "paging", "rate-limits", "idempotency"),
}

_FENCE = re.compile(r"^(\s*)(`{3,}|~{3,})\s*([A-Za-z0-9_+-]*)\s*$")
_LINK = re.compile(r"!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_INLINE_CODE = re.compile(r"`[^`\n]*`")
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


class Block(object):
    """One fenced code block: language tag, line number of its first line, and text."""

    def __init__(self, lang: str, line: int, text: str) -> None:
        self.lang = lang
        self.line = line
        self.text = text


def _markdown_in(folder: str, deep: bool) -> List[str]:
    found = []
    base = os.path.join(SITE, folder)
    if not os.path.isdir(base):
        return found
    for where, dirs, names in os.walk(base):
        dirs[:] = sorted(d for d in dirs if not d.startswith((".", "_")))
        if not deep:
            dirs[:] = []
        for name in sorted(names):
            if name.endswith(".md"):
                full = os.path.join(where, name)
                found.append(os.path.relpath(full, SITE).replace(os.sep, "/"))
    return found


def own_pages() -> List[str]:
    """Pages these tests cover, as paths relative to `docs/site` with `/` separators."""
    pages = []
    if os.path.isfile(os.path.join(SITE, "index.md")):
        pages.append("index.md")
    for folder in NAMED_ONLY:
        for name in PLANNED[folder]:
            rel = "%s/%s.md" % (folder, name)
            if os.path.isfile(page_path(rel)):
                pages.append(rel)
    for folder in WHOLE_FOLDERS:
        pages.extend(_markdown_in(folder, deep=True))
    return sorted(set(pages))


def hand_written_pages() -> List[str]:
    """`own_pages()` without the generated API reference."""
    return [rel for rel in own_pages() if not rel.startswith("api/reference/")]


def all_pages() -> List[str]:
    """Every Markdown page under `docs/site`, relative, sorted."""
    found = []
    for where, dirs, names in os.walk(SITE):
        dirs[:] = sorted(d for d in dirs if not d.startswith((".", "_")))
        for name in sorted(names):
            if name.endswith(".md"):
                full = os.path.join(where, name)
                found.append(os.path.relpath(full, SITE).replace(os.sep, "/"))
    return sorted(found)


def page_path(rel: str) -> str:
    return os.path.join(SITE, *rel.split("/"))


def read_lines(rel: str) -> List[str]:
    with open(page_path(rel), encoding="utf-8") as handle:
        return handle.read().split("\n")


def front_matter(lines: List[str]) -> Tuple[Optional[Dict[str, object]], int]:
    """`(front matter as a dict, index of the first body line)`. The dict is None when the
    page has no front matter or it is not a YAML mapping."""
    if not lines or lines[0].strip() != "---":
        return None, 0
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            try:
                data = yaml.safe_load("\n".join(lines[1:index]))
            except yaml.YAMLError:
                return None, index + 1
            return (data if isinstance(data, dict) else None), index + 1
    return None, 0


def walk(lines: List[str]) -> Tuple[List[Block], List[Tuple[int, str]]]:
    """Split a page into fenced blocks and prose lines `(line number, text)`.

    Line numbers start at 1. The front matter is left out of both.
    """
    _, start = front_matter(lines)
    blocks = []  # type: List[Block]
    prose = []  # type: List[Tuple[int, str]]
    fence = None  # type: Optional[Tuple[str, int]]
    lang = ""
    first = 0
    held = []  # type: List[str]
    for index in range(start, len(lines)):
        line = lines[index]
        found = _FENCE.match(line)
        if fence is None:
            if found:
                fence = (found.group(2)[0], len(found.group(2)))
                lang = found.group(3).lower()
                first = index + 2
                held = []
            else:
                prose.append((index + 1, line))
            continue
        closes = (found is not None and found.group(2)[0] == fence[0]
                  and len(found.group(2)) >= fence[1] and not found.group(3))
        if closes:
            blocks.append(Block(lang, first, "\n".join(held)))
            fence = None
        else:
            held.append(line)
    return blocks, prose


def links(lines: List[str]) -> Iterator[Tuple[int, str]]:
    """Every link target in the prose of a page, with its line number."""
    _, prose = walk(lines)
    for number, line in prose:
        for found in _LINK.finditer(_INLINE_CODE.sub("", line)):
            yield number, found.group(1)


def is_external(target: str) -> bool:
    return bool(_SCHEME.match(target)) or target.startswith("//")


def inline_code(lines: List[str]) -> Iterator[Tuple[int, str]]:
    """Every inline code span in the prose of a page, without the backticks."""
    _, prose = walk(lines)
    for number, line in prose:
        for found in _INLINE_CODE.finditer(line):
            yield number, found.group(0)[1:-1]


def _meta(rel: str) -> Dict[str, object]:
    """The front matter of a page; empty when the page is missing or has none."""
    try:
        data, _ = front_matter(read_lines(rel))
    except OSError:
        return {}
    return data or {}


def title_of(rel: str) -> str:
    return str(_meta(rel).get("title") or "")


def order_of(rel: str) -> float:
    value = _meta(rel).get("order")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 1000000.0
    return float(value)
