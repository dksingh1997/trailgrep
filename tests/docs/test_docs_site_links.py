"""Links and page shape of the covered pages (see `test_docs_site_common.own_pages`).

- Every page the documentation plan names exists.
- Every relative link resolves to a Markdown page inside `docs/site/`. A link that leaves
  the folder is a failure too: the site builder reports it as broken.
- Every page can be reached: the landing page of its folder links it.
- The pages keep to `docs/spec/docs-style.md`: front matter, one heading that repeats the
  title, "The shortest example" and a closing "Limits" section on hand-written pages,
  only the allowed code-fence tags, no raw HTML, no images, no `#anchor` links.
"""

import os
import posixpath
import re
from typing import List, Set

import pytest

import test_docs_site_common as common

PAGES = common.own_pages()
HAND_WRITTEN = common.hand_written_pages()
FENCE_TAGS = ("query", "yaml", "bash", "json", "python", "text")
_HTML = re.compile(r"</?[A-Za-z][A-Za-z0-9]*(\s[^<>]*)?/?>")
_INLINE_CODE = re.compile(r"`[^`\n]*`")


def _resolve(rel: str, target: str) -> str:
    return posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))


def _linked_from(rel: str) -> Set[str]:
    return set(_resolve(rel, target) for _, target in common.links(common.read_lines(rel))
               if not common.is_external(target))


def test_every_planned_page_exists():
    missing = []
    for folder, names in sorted(common.PLANNED.items()):
        for name in names:
            rel = "%s/%s.md" % (folder, name)
            if not os.path.isfile(common.page_path(rel)):
                missing.append(rel)
    assert not missing, "missing pages: %s" % ", ".join(missing)
    assert os.path.isfile(common.page_path("index.md"))
    assert os.path.isfile(common.page_path("api/reference/index.md"))
    assert len(HAND_WRITTEN) >= 47, len(HAND_WRITTEN)


@pytest.mark.parametrize("rel", PAGES)
def test_relative_links_resolve(rel):
    failures = []
    for number, target in common.links(common.read_lines(rel)):
        where = "docs/site/%s:%d" % (rel, number)
        if common.is_external(target):
            continue
        if "#" in target:
            failures.append("%s: %s uses an anchor; link the page" % (where, target))
            continue
        if not target.endswith(".md"):
            failures.append("%s: %s is not a link to a .md page" % (where, target))
            continue
        resolved = _resolve(rel, target)
        if resolved.startswith(".."):
            failures.append("%s: %s leaves docs/site; the site builder cannot follow it"
                            % (where, target))
        elif not os.path.isfile(common.page_path(resolved)):
            failures.append("%s: %s does not exist (resolved to docs/site/%s)"
                            % (where, target, resolved))
    assert not failures, "\n".join(failures)


def test_the_link_check_sees_links():
    count = sum(1 for rel in HAND_WRITTEN for _ in common.links(common.read_lines(rel)))
    assert count >= 400, count


@pytest.mark.parametrize("folder", ["ingestion", "detections", "triage", "dashboards",
                                    "operations", "api", "api/reference"])
def test_landing_page_links_every_page_of_its_folder(folder):
    landing = "%s/index.md" % folder
    reachable = _linked_from(landing)
    missing = [rel for rel in PAGES
               if posixpath.dirname(rel) == folder and rel != landing and rel not in reachable]
    assert not missing, "%s does not link %s" % (landing, ", ".join(missing))


def test_landing_pages_link_their_sub_folders():
    assert "api/reference/index.md" in _linked_from("api/index.md")
    for sub in ("sources", "storage", "streams"):
        assert "ingestion/%s/index.md" % sub in _linked_from("ingestion/index.md"), sub
    assert "detections/sinks.md" in _linked_from("detections/index.md")


def test_sections_link_each_other():
    """The cross-links a reader needs to move along the path of a log: ingestion to
    detections to triage, and operations and the API from the places that mention them."""
    assert "detections/index.md" in _linked_from("ingestion/index.md")
    assert "triage/alerts.md" in _linked_from("detections/index.md")
    assert "detections/rule-types.md" in _linked_from("triage/index.md")
    assert "api/reference/index.md" in _linked_from("index.md")
    assert "operations/configuration.md" in _linked_from("api/rate-limits.md")


@pytest.mark.parametrize("rel", PAGES)
def test_front_matter_and_heading(rel):
    lines = common.read_lines(rel)
    data, _ = common.front_matter(lines)
    assert data is not None, "docs/site/%s: no front matter, or it is not valid YAML" % rel
    for key in ("title", "description", "order"):
        assert data.get(key) not in (None, ""), "docs/site/%s: front matter lacks %s" % (rel, key)
    assert isinstance(data["order"], int) and not isinstance(data["order"], bool)
    description = str(data["description"])
    assert description.endswith(".") and "\n" not in description.strip()
    _, prose = common.walk(lines)
    headings = [text[2:].strip() for _, text in prose if text.startswith("# ")]
    assert headings == [str(data["title"])], (
        "docs/site/%s: expected one `# %s` heading, found %s" % (rel, data["title"], headings))


@pytest.mark.parametrize("rel", HAND_WRITTEN)
def test_page_has_a_shortest_example_and_ends_with_limits(rel):
    _, prose = common.walk(common.read_lines(rel))
    sections = [text for _, text in prose if text.startswith("## ")]
    assert "## The shortest example" in sections, "docs/site/%s" % rel
    assert sections[-1] == "## Limits", "docs/site/%s ends with %r" % (rel, sections[-1])


@pytest.mark.parametrize("rel", HAND_WRITTEN)
def test_shortest_example_shows_something(rel):
    """The section holds a code block, or (on the triage landing page, which walks
    through calls) a numbered list."""
    lines = common.read_lines(rel)
    start = lines.index("## The shortest example")
    end = start + 1
    while end < len(lines) and not lines[end].startswith("## "):
        end += 1
    body = lines[start + 1:end]
    shows = any(line.startswith("```") for line in body) or any(
        re.match(r"^\d+\. ", line) for line in body)
    assert shows, "docs/site/%s: the shortest example has no example" % rel


@pytest.mark.parametrize("rel", PAGES)
def test_markdown_stays_in_the_allowed_subset(rel):
    lines = common.read_lines(rel)
    blocks, prose = common.walk(lines)
    failures = []
    for block in blocks:
        if block.lang not in FENCE_TAGS:
            failures.append("docs/site/%s:%d: code fence tag %r is not one of %s"
                            % (rel, block.line - 1, block.lang, ", ".join(FENCE_TAGS)))
    for number, line in prose:
        bare = _INLINE_CODE.sub("", line)
        if _HTML.search(bare):
            failures.append("docs/site/%s:%d: raw HTML" % (rel, number))
        if "![" in bare:
            failures.append("docs/site/%s:%d: an image" % (rel, number))
        if re.match(r"^#{5,} ", line):
            failures.append("docs/site/%s:%d: heading deeper than ####" % (rel, number))
    assert not failures, "\n".join(failures)


def test_addresses_and_accounts_are_the_stand_in_ones():
    """Examples use the stand-in identifiers the house rules allow: AWS account
    111122223333 and the address ranges reserved for documentation."""
    failures = []  # type: List[str]
    address = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
    account = re.compile(r"(?:arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:|AWSLogs/|"
                         r"[Aa]ccount(?:Id)?\W{1,6})(\d{12})\b")
    allowed = ("198.51.100.", "203.0.113.", "192.0.2.", "127.0.0.", "0.0.0.0", "10.",
               "172.16.", "192.168.", "169.254.")
    for rel in HAND_WRITTEN:
        for number, line in enumerate(common.read_lines(rel), 1):
            for found in address.finditer(line):
                text = found.group(0)
                if all(int(part) <= 255 for part in found.groups()) and not text.startswith(
                        allowed):
                    failures.append("docs/site/%s:%d: address %s is not from a documentation "
                                    "range" % (rel, number, text))
            for number_found in account.findall(line):
                if number_found != "111122223333":
                    failures.append("docs/site/%s:%d: AWS account %s; use 111122223333"
                                    % (rel, number, number_found))
    assert not failures, "\n".join(failures)
