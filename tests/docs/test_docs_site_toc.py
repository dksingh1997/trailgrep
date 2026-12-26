"""The table of contents `docs/site/toc.yaml` and the entry page `docs/site/index.md`.

The table of contents lists every page of the documentation in reading order:

    home:      the entry page
    sections:  one item per top-level folder, in the order of `SECTIONS` below
      folder   the folder under docs/site
      title    the short name of the section
      pages    the pages directly in the folder: `path` (relative to docs/site), `title`
      groups   one item per sub-folder, with the same keys

A section that is planned and has no page yet is listed with `pages: []`, so that its
place in the order is fixed before its first page exists.

The tests check that every `.md` under `docs/site/` is in the table of contents, that
every entry is a file, and that titles and order follow the pages. A section whose
folder is missing or holds no page is skipped. The entry page must link every section.

Both files are written from the pages on disk. After adding, renaming or reordering a
page, run:

    /usr/bin/python3 tests/docs/test_docs_site_toc.py --write

Section order and section titles are the only things edited by hand: change `SECTIONS`.
"""

import json
import os
import posixpath
import sys
from typing import Any, Dict, List, Optional, Tuple

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import test_docs_site_common as common  # noqa: E402

TOC = os.path.join(common.SITE, "toc.yaml")
HOME = "index.md"
REFRESH = "run: /usr/bin/python3 tests/docs/test_docs_site_toc.py --write"

# Folder and short title of each section, in reading order. A folder found on disk that
# is not named here is added after these, with the title of its landing page.
SECTIONS = (
    ("overview", "Overview"),
    ("getting-started", "Getting started"),
    ("ingestion", "Ingestion"),
    ("transform", "Transform and enrich"),
    ("query", "Query language"),
    ("detections", "Detections"),
    ("triage", "Triage"),
    ("dashboards", "Dashboards"),
    ("reports", "Reports"),
    ("compliance", "Compliance"),
    ("respond", "Respond"),
    ("system-indexes", "Built-in indexes"),
    ("operations", "Operations"),
    ("admin", "Administration"),
    ("ai", "MCP and AI"),
    ("api", "API"),
    ("cli", "Command line"),
    ("sdk", "Python SDK"),
    ("use-cases", "Use cases"),
)

SECTIONS_HEADING = "## All sections"
SECTIONS_INTRO = [
    "Every section, in reading order. The complete list of pages is in `toc.yaml`, in the",
    "same folder as this page.",
]

_HEADER = """\
# Table of contents of the Trailgrep documentation: every page under docs/site/, in reading
# order. Paths are relative to docs/site/.
#
# This file is written from the pages on disk. Do not edit it by hand. After adding,
# renaming or reordering a page, run:
#
#   /usr/bin/python3 tests/docs/test_docs_site_toc.py --write
#
# Sections come in the order set in that file. Inside a folder the landing page index.md
# comes first, then the pages by the `order` of their front matter, then by title.
# A section with `pages: []` is planned and has no page yet.
"""


# --------------------------------------------------------------------------- building


def _pretty(name: str) -> str:
    words = name.replace("-", " ").replace("_", " ").strip()
    return words[:1].upper() + words[1:] if words else name


def _sorted(pages: List[str]) -> List[str]:
    def key(rel: str) -> Tuple[int, float, str, str]:
        first = 0 if posixpath.basename(rel) == "index.md" else 1
        return (first, common.order_of(rel), common.title_of(rel).lower(), rel)
    return sorted(pages, key=key)


def _entries(pages: List[str]) -> List[Dict[str, str]]:
    return [{"path": rel, "title": common.title_of(rel) or _pretty(posixpath.basename(rel)[:-3])}
            for rel in _sorted(pages)]


def build(pages: Optional[List[str]] = None) -> Dict[str, Any]:
    """The table of contents for the pages on disk, as plain data."""
    pages = common.all_pages() if pages is None else pages
    by_folder = {}  # type: Dict[str, List[str]]
    for rel in pages:
        by_folder.setdefault(posixpath.dirname(rel), []).append(rel)
    top = sorted(set(folder.split("/")[0] for folder in by_folder if folder))
    names = [name for name, _ in SECTIONS]
    titles = dict(SECTIONS)
    sections = []
    for name in names + [folder for folder in top if folder not in names]:
        landing = "%s/index.md" % name
        title = titles.get(name) or (common.title_of(landing) if landing in pages else "") \
            or _pretty(name)
        section = {"folder": name, "title": title,
                   "pages": _entries(by_folder.get(name, []))}  # type: Dict[str, Any]
        groups = []
        for folder in sorted(by_folder):
            if not folder.startswith(name + "/"):
                continue
            landing = "%s/index.md" % folder
            group_title = (common.title_of(landing) if landing in pages else "") \
                or _pretty(posixpath.basename(folder))
            groups.append({"folder": folder, "title": group_title,
                           "pages": _entries(by_folder[folder])})
        if groups:
            section["groups"] = groups
        sections.append(section)
    toc = {"sections": sections}  # type: Dict[str, Any]
    if HOME in pages:
        toc = {"home": {"path": HOME, "title": common.title_of(HOME)}, "sections": sections}
    return toc


def _quoted(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)


def _page_lines(entries: List[Dict[str, str]], indent: str) -> List[str]:
    if not entries:
        return ["%spages: []" % indent]
    lines = ["%spages:" % indent]
    for entry in entries:
        lines.append("%s  - path: %s" % (indent, entry["path"]))
        lines.append("%s    title: %s" % (indent, _quoted(entry["title"])))
    return lines


def render(toc: Optional[Dict[str, Any]] = None) -> str:
    """The text of `toc.yaml`."""
    toc = build() if toc is None else toc
    lines = _HEADER.rstrip("\n").split("\n") + [""]
    if "home" in toc:
        lines += ["home:", "  path: %s" % toc["home"]["path"],
                  "  title: %s" % _quoted(toc["home"]["title"]), ""]
    lines.append("sections:")
    for section in toc["sections"]:
        lines.append("  - folder: %s" % section["folder"])
        lines.append("    title: %s" % _quoted(section["title"]))
        lines += _page_lines(section["pages"], "    ")
        if section.get("groups"):
            lines.append("    groups:")
            for group in section["groups"]:
                lines.append("      - folder: %s" % group["folder"])
                lines.append("        title: %s" % _quoted(group["title"]))
                lines += _page_lines(group["pages"], "        ")
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def _description(rel: str) -> str:
    data, _ = common.front_matter(common.read_lines(rel))
    text = " ".join(str((data or {}).get("description") or "").split())
    return text.replace("|", "\\|")


def sections_table(toc: Optional[Dict[str, Any]] = None) -> List[str]:
    """The lines under `## All sections` on the entry page."""
    toc = build() if toc is None else toc
    lines = [""] + SECTIONS_INTRO + ["", "| Section | What it covers |", "|---|---|"]
    for section in toc["sections"]:
        if not section["pages"]:
            continue
        landing = section["pages"][0]["path"]
        lines.append("| [%s](%s) | %s |" % (section["title"], landing, _description(landing)))
    return lines + [""]


def _region(lines: List[str]) -> Tuple[int, int]:
    """Indexes of the first line after the sections heading and of the next heading."""
    start = lines.index(SECTIONS_HEADING) + 1
    end = start
    while end < len(lines) and not lines[end].startswith("## "):
        end += 1
    return start, end


def render_home(toc: Optional[Dict[str, Any]] = None) -> str:
    """The entry page with its section table brought up to date."""
    lines = common.read_lines(HOME)
    start, end = _region(lines)
    return "\n".join(lines[:start] + sections_table(toc) + lines[end:])


def write() -> List[str]:
    changed = []
    wanted = {TOC: render()}
    if os.path.isfile(common.page_path(HOME)):
        wanted[common.page_path(HOME)] = render_home()
    for path, text in wanted.items():
        try:
            with open(path, encoding="utf-8") as handle:
                if handle.read() == text:
                    continue
        except OSError:
            pass
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        changed.append(os.path.relpath(path, common.ROOT))
    return changed


# --------------------------------------------------------------------------- reading


def load() -> Dict[str, Any]:
    with open(TOC, encoding="utf-8") as handle:
        return yaml.safe_load(handle.read())


def page_lists(toc: Dict[str, Any]) -> List[Tuple[str, List[Dict[str, str]]]]:
    """`(folder, entries)` for every section and group of a table of contents."""
    found = []
    for section in toc.get("sections") or []:
        found.append((section["folder"], section.get("pages") or []))
        for group in section.get("groups") or []:
            found.append((group["folder"], group.get("pages") or []))
    return found


def listed(toc: Dict[str, Any]) -> List[str]:
    paths = [entry["path"] for _, entries in page_lists(toc) for entry in entries]
    if toc.get("home"):
        paths.append(toc["home"]["path"])
    return paths


def on_disk(folder: str) -> List[str]:
    """Pages directly in `folder`; an empty list when it is missing or still empty."""
    return [rel for rel in common.all_pages() if posixpath.dirname(rel) == folder]


# --------------------------------------------------------------------------- tests


def test_toc_parses_and_has_the_documented_shape():
    toc = load()
    assert sorted(toc) == ["home", "sections"]
    assert toc["home"]["path"] == HOME
    assert isinstance(toc["sections"], list) and toc["sections"]
    for section in toc["sections"]:
        assert set(section) <= {"folder", "title", "pages", "groups"}, section["folder"]
        assert "/" not in section["folder"]
        assert section["title"]
        assert isinstance(section["pages"], list)
        for group in section.get("groups") or []:
            assert sorted(group) == ["folder", "pages", "title"]
            assert group["folder"].startswith(section["folder"] + "/")
            assert group["pages"], "%s is listed without pages" % group["folder"]
    for folder, entries in page_lists(toc):
        for entry in entries:
            assert sorted(entry) == ["path", "title"]
            assert posixpath.dirname(entry["path"]) == folder, entry["path"]


def test_toc_names_every_planned_section_in_order():
    folders = [section["folder"] for section in load()["sections"]]
    planned = [name for name, _ in SECTIONS]
    assert folders[:len(planned)] == planned
    assert len(set(folders)) == len(folders)
    titles = dict(SECTIONS)
    for section in load()["sections"]:
        if section["folder"] in titles:
            assert section["title"] == titles[section["folder"]]


def test_every_page_on_disk_is_in_the_toc():
    names = set(listed(load()))
    missing = [rel for rel in common.all_pages() if rel not in names]
    assert not missing, "not in docs/site/toc.yaml: %s\n%s" % (", ".join(missing), REFRESH)


def test_every_toc_entry_is_a_page_on_disk():
    paths = listed(load())
    gone = [rel for rel in paths if not os.path.isfile(common.page_path(rel))]
    assert not gone, "docs/site/toc.yaml names pages that do not exist: %s\n%s" % (
        ", ".join(gone), REFRESH)
    twice = sorted(set(rel for rel in paths if paths.count(rel) > 1))
    assert not twice, "listed twice: %s" % ", ".join(twice)


def test_sections_that_are_still_empty_are_skipped_not_failed():
    """A planned section may have no folder or an empty one. It then has `pages: []` and
    nothing else is asked of it. A section that has pages on disk lists them."""
    checked = 0
    for section in load()["sections"]:
        here = on_disk(section["folder"])
        if not here:
            assert section["pages"] == [], (
                "%s has no page on disk but the table of contents lists some"
                % section["folder"])
            continue
        checked += 1
        assert sorted(entry["path"] for entry in section["pages"]) == sorted(here), (
            "%s: %s" % (section["folder"], REFRESH))
    assert checked >= 16


def test_toc_titles_and_order_follow_the_pages():
    for folder, entries in page_lists(load()):
        paths = [entry["path"] for entry in entries]
        assert paths == _sorted(paths), "%s is not in page order. %s" % (folder, REFRESH)
        for entry in entries:
            assert entry["title"] == common.title_of(entry["path"]), (
                "%s: the title changed. %s" % (entry["path"], REFRESH))


def test_toc_is_what_the_writer_would_write():
    with open(TOC, encoding="utf-8") as handle:
        assert handle.read() == render(), "docs/site/toc.yaml is out of date. %s" % REFRESH


def test_a_landing_page_comes_first_in_its_folder():
    for folder, entries in page_lists(load()):
        paths = [entry["path"] for entry in entries]
        landing = "%s/index.md" % folder
        if landing in paths:
            assert paths[0] == landing


def test_builder_handles_new_empty_and_unknown_folders():
    """The cases the brief names, on a made-up page list: a planned section with no page,
    a folder nobody planned, and a sub-folder."""
    pages = ["index.md", "overview/index.md", "ingestion/index.md",
             "ingestion/sources/index.md", "zebra/index.md"]
    toc = build(pages)
    folders = [section["folder"] for section in toc["sections"]]
    assert folders[-1] == "zebra" and folders.index("respond") < folders.index("zebra")
    by_folder = dict((section["folder"], section) for section in toc["sections"])
    assert [entry["path"] for entry in by_folder["overview"]["pages"]] == ["overview/index.md"]
    assert [group["folder"] for group in by_folder["ingestion"]["groups"]] == [
        "ingestion/sources"]
    text = render(toc)
    assert yaml.safe_load(text)["home"]["path"] == "index.md"
    assert "  - folder: zebra\n" in text
    without = build([rel for rel in pages if not rel.startswith("overview/")])
    empty = dict((section["folder"], section) for section in without["sections"])["overview"]
    assert empty["pages"] == [] and "groups" not in empty
    assert "  - folder: overview\n    title: \"Overview\"\n    pages: []\n" in render(without)


def test_entry_page_links_every_section_that_has_pages():
    lines = common.read_lines(HOME)
    start, end = _region(lines)
    assert lines[start:end] == sections_table(), (
        "the section table of docs/site/index.md is out of date. %s" % REFRESH)
    targets = set(target for _, target in common.links(lines))
    for section in load()["sections"]:
        if section["pages"]:
            assert section["pages"][0]["path"] in targets, section["folder"]


def test_entry_page_is_the_home_of_the_toc():
    toc = load()
    assert toc["home"]["title"] == common.title_of(HOME)
    data, _ = common.front_matter(common.read_lines(HOME))
    assert data and data.get("description") and isinstance(data.get("order"), int)


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--write"]:
        changed = write()
        for path in changed:
            print("wrote %s" % path)
        print("%d file(s) written" % len(changed))
        return 0
    if args == ["--check"]:
        stale = []
        try:
            with open(TOC, encoding="utf-8") as handle:
                if handle.read() != render():
                    stale.append("docs/site/toc.yaml")
        except OSError:
            stale.append("docs/site/toc.yaml")
        with open(common.page_path(HOME), encoding="utf-8") as handle:
            if handle.read() != render_home():
                stale.append("docs/site/index.md")
        for path in stale:
            print("stale: %s" % path)
        if stale:
            print(REFRESH)
        return 1 if stale else 0
    print("usage: python3 tests/docs/test_docs_site_toc.py --write | --check")
    return 2


if __name__ == "__main__":
    sys.exit(main())
