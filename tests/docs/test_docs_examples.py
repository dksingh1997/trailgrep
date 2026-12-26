"""Checks every Markdown page under `docs/site/`.

For each page:

- the front matter has `title`, `description` and `order` (use-case pages also need
  `summary` and `persona`);
- every relative link points at a file that exists;
- every ```query block parses with `trailgrep.query.parse`;
- every ```yaml block is valid YAML, and when it has a top-level `query:` key the query
  parses and the rule has the fields the detections spec requires.

Failures are reported as `file:line: error`, one per line. Run this file directly to print
every failure in every page without pytest:

    /usr/bin/python3 tests/docs/test_docs_examples.py
"""

import os
import re
import sys
from typing import Any, Dict, Iterator, List, Optional, Tuple

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SITE = os.path.join(ROOT, "docs", "site")
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

REQUIRED_KEYS = ("title", "description", "order")
USE_CASE_KEYS = ("summary", "persona")
SEVERITIES = ("info", "low", "medium", "high", "critical")
STATUSES = ("active", "staging", "paused")
DURATION = re.compile(r"^(\d+)([smhd])$")
RULE_ID = re.compile(r"^[a-z0-9._-]+$")
SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}

_FENCE = re.compile(r"^(\s*)(`{3,}|~{3,})\s*([A-Za-z0-9_+-]*)\s*$")
_LINK = re.compile(r"!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_INLINE_CODE = re.compile(r"`[^`\n]*`")
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")

Failure = Tuple[str, int, str]


class Block(object):
    """One fenced code block: its language tag, first content line number and text."""

    def __init__(self, lang: str, line: int, text: str) -> None:
        self.lang = lang
        self.line = line
        self.text = text


def site_files() -> List[str]:
    found = []
    for folder, dirs, names in os.walk(SITE):
        dirs[:] = sorted(d for d in dirs if not d.startswith("_") and not d.startswith("."))
        for name in sorted(names):
            if name.endswith(".md"):
                found.append(os.path.join(folder, name))
    return sorted(found)


def rel(path: str) -> str:
    return os.path.relpath(path, ROOT)


def read(path: str) -> List[str]:
    with open(path, encoding="utf-8") as handle:
        return handle.read().split("\n")


def split_front_matter(lines: List[str]) -> Tuple[Optional[str], int]:
    """Return `(front matter text, index of the first body line)`; text is None if absent."""
    if not lines or lines[0].strip() != "---":
        return None, 0
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            return "\n".join(lines[1:index]), index + 1
    return None, 0


def scan(lines: List[str], start: int) -> Tuple[List[Block], List[Tuple[int, str]]]:
    """Split the body into fenced blocks and prose lines (1-based line numbers)."""
    blocks = []  # type: List[Block]
    prose = []  # type: List[Tuple[int, str]]
    fence = None  # type: Optional[str]
    indent = 0
    lang = ""
    first = 0
    buffer = []  # type: List[str]
    for index in range(start, len(lines)):
        line = lines[index]
        match = _FENCE.match(line)
        if fence is None:
            if match:
                indent = len(match.group(1))
                fence = match.group(2)
                lang = match.group(3).lower()
                first = index + 2
                buffer = []
            else:
                prose.append((index + 1, line))
            continue
        closes = (
            match is not None
            and not match.group(3)
            and match.group(2)[0] == fence[0]
            and len(match.group(2)) >= len(fence)
        )
        if closes:
            blocks.append(Block(lang, first, "\n".join(buffer)))
            fence = None
        else:
            buffer.append(line[indent:] if line[:indent].strip() == "" else line)
    if fence is not None:
        blocks.append(Block(lang, first, "\n".join(buffer)))
    return blocks, prose


def line_of_offset(block: Block, offset: Optional[int]) -> int:
    if offset is None or offset < 0:
        return block.line
    return block.line + block.text.count("\n", 0, min(offset, len(block.text)))


# --------------------------------------------------------------------------- checks


def check_front_matter(path: str) -> List[Failure]:
    name = rel(path)
    lines = read(path)
    text, _ = split_front_matter(lines)
    if text is None:
        return [(name, 1, "no front matter: the page must start with a --- block")]
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        return [(name, 1, "front matter is not valid YAML: %s" % _one_line(error))]
    if not isinstance(data, dict):
        return [(name, 1, "front matter must be a mapping of keys to values")]
    failures = []  # type: List[Failure]
    for key in REQUIRED_KEYS:
        value = data.get(key)
        if value is None or (isinstance(value, str) and not value.strip()):
            failures.append((name, 1, "front matter is missing `%s`" % key))
    order = data.get("order")
    if order is not None and (isinstance(order, bool) or not isinstance(order, (int, float))):
        failures.append((name, 1, "front matter `order` must be a number, got %r" % (order,)))
    parts = os.path.relpath(path, SITE).split(os.sep)
    if parts[0] == "use-cases" and parts[-1] != "index.md":
        for key in USE_CASE_KEYS:
            value = data.get(key)
            if not isinstance(value, str) or not value.strip():
                failures.append((name, 1, "use-case front matter is missing `%s`" % key))
        summary = data.get("summary")
        if isinstance(summary, str) and "\n" in summary.strip():
            failures.append((name, 1, "front matter `summary` must be one line"))
    return failures


def check_links(path: str) -> List[Failure]:
    name = rel(path)
    lines = read(path)
    _, start = split_front_matter(lines)
    _, prose = scan(lines, start)
    failures = []  # type: List[Failure]
    for number, line in prose:
        for match in _LINK.finditer(_INLINE_CODE.sub("", line)):
            target = match.group(1)
            if target.startswith("#") or _SCHEME.match(target):
                continue
            target = target.split("#", 1)[0].split("?", 1)[0]
            if not target:
                continue
            if target.startswith("/"):
                failures.append((name, number, "link `%s` is absolute; use a relative path" % target))
                continue
            resolved = os.path.normpath(os.path.join(os.path.dirname(path), target))
            if not os.path.isfile(resolved):
                failures.append(
                    (name, number, "link `%s` points at a file that does not exist" % target)
                )
    return failures


def _parse_query(text: str) -> Optional[Tuple[Optional[int], str]]:
    """Return None when the query parses, else `(character offset, message)`."""
    from trailgrep.query import QueryError, parse

    try:
        parse(text)
    except QueryError as error:
        return getattr(error, "position", None), getattr(error, "message", None) or str(error)
    except Exception as error:  # a parser crash is a failure of the example too
        return None, "%s: %s" % (type(error).__name__, error)
    return None


def check_query_blocks(path: str) -> List[Failure]:
    name = rel(path)
    lines = read(path)
    _, start = split_front_matter(lines)
    blocks, _ = scan(lines, start)
    failures = []  # type: List[Failure]
    for block in blocks:
        if block.lang != "query":
            continue
        if not block.text.strip():
            failures.append((name, block.line, "empty query block"))
            continue
        problem = _parse_query(block.text)
        if problem is not None:
            offset, message = problem
            failures.append((name, line_of_offset(block, offset), "query does not parse: %s" % message))
    return failures


def _yaml_documents(block: Block) -> Iterator[Any]:
    for document in yaml.safe_load_all(block.text):
        yield document


def _key_line(block: Block, key: str) -> int:
    for offset, line in enumerate(block.text.split("\n")):
        if re.match(r"^%s\s*:" % re.escape(key), line):
            return block.line + offset
    return block.line


def check_yaml_blocks(path: str, parse_queries: bool = True) -> List[Failure]:
    name = rel(path)
    lines = read(path)
    _, start = split_front_matter(lines)
    blocks, _ = scan(lines, start)
    failures = []  # type: List[Failure]
    for block in blocks:
        if block.lang not in ("yaml", "yml"):
            continue
        try:
            documents = list(_yaml_documents(block))
        except yaml.YAMLError as error:
            mark = getattr(error, "problem_mark", None)
            line = block.line + (mark.line if mark is not None else 0)
            failures.append((name, line, "yaml block is not valid YAML: %s" % _one_line(error)))
            continue
        for document in documents:
            if not isinstance(document, dict):
                continue
            if document.get("type") == "correlation":
                failures.extend(
                    (name, line, message) for line, message in _check_correlation(block, document)
                )
                continue
            if "query" not in document:
                continue
            query = document["query"]
            line = _key_line(block, "query")
            if not isinstance(query, str) or not query.strip():
                failures.append((name, line, "`query` must be a non-empty string"))
                continue
            if "id" in document:
                failures.extend(
                    (name, where, message) for where, message in _check_rule(block, document)
                )
            if parse_queries:
                problem = _parse_query(query)
                if problem is not None:
                    failures.append((name, line, "rule query does not parse: %s" % problem[1]))
    return failures


def _duration(value: Any) -> Optional[int]:
    match = DURATION.match(str(value)) if value is not None else None
    if not match:
        return None
    return int(match.group(1)) * SECONDS[match.group(2)]


def _check_rule(block: Block, rule: Dict[str, Any]) -> List[Tuple[int, str]]:
    """The checks from `docs/spec/detections.md` that need no engine."""
    problems = []  # type: List[Tuple[int, str]]
    for key in ("id", "name", "severity", "query"):
        if not rule.get(key):
            problems.append((block.line, "rule is missing required field `%s`" % key))
    rule_id = rule.get("id")
    if rule_id and not RULE_ID.match(str(rule_id)):
        problems.append((_key_line(block, "id"), "rule id `%s` must match [a-z0-9._-]+" % rule_id))
    severity = rule.get("severity")
    if severity and severity not in SEVERITIES:
        problems.append((_key_line(block, "severity"), "unknown severity `%s`" % severity))
    status = rule.get("status")
    if status is not None and status not in STATUSES:
        problems.append((_key_line(block, "status"), "unknown status `%s`" % status))
    seconds = {}  # type: Dict[str, int]
    for key in ("window", "every", "dedup"):
        if key not in rule:
            continue
        value = _duration(rule[key])
        if value is None:
            problems.append((_key_line(block, key), "`%s: %s` is not a duration like 5m" % (key, rule[key])))
        else:
            seconds[key] = value
    window = seconds.get("window", 300)
    every = seconds.get("every", 60)
    if every > window:
        problems.append((_key_line(block, "every"), "`every` must not exceed `window`"))
    if window > 30 * 86400:
        problems.append((_key_line(block, "window"), "`window` may be at most 30 days"))
    group_by = rule.get("group_by")
    if group_by is not None and not (
        isinstance(group_by, list) and all(isinstance(item, str) for item in group_by)
    ):
        problems.append((_key_line(block, "group_by"), "`group_by` must be a list of field names"))
    for index, test in enumerate(rule.get("tests") or []):
        if not isinstance(test, dict) or "events" not in test or "expect" not in test:
            problems.append(
                (_key_line(block, "tests"), "test %d needs `events` and `expect`" % (index + 1))
            )
    return problems


def _check_correlation(block: Block, rule: Dict[str, Any]) -> List[Tuple[int, str]]:
    problems = []  # type: List[Tuple[int, str]]
    for key in ("id", "name", "severity", "entity", "within"):
        if not rule.get(key):
            problems.append((block.line, "correlation rule is missing `%s`" % key))
    if rule.get("severity") and rule["severity"] not in SEVERITIES:
        problems.append((_key_line(block, "severity"), "unknown severity `%s`" % rule["severity"]))
    if "within" in rule and _duration(rule["within"]) is None:
        problems.append((_key_line(block, "within"), "`within` is not a duration like 30m"))
    members = [key for key in ("sequence", "all_of", "any_of") if key in rule]
    if len(members) != 1:
        problems.append((block.line, "correlation rule needs one of `sequence`, `all_of`, `any_of`"))
    return problems


_CODE_SPAN = re.compile(r"`([^`]+)`")
_TABLE_RULE = re.compile(r"^\|?\s*:?-{3,}")
_NOT_QUERIES = ("let", "in")


def _cells(line: str) -> List[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def check_translation_tables(path: str) -> List[Failure]:
    """Parse the code in every table column headed `Trailgrep`.

    A cell holds a filter (`eventName=ConsoleLogin`) or one stage (`sort -count`), so each
    code span must parse on its own or after `* | `. Command-line flags are skipped.
    """
    name = rel(path)
    lines = read(path)
    _, start = split_front_matter(lines)
    _, prose = scan(lines, start)
    failures = []  # type: List[Failure]
    column = None  # type: Optional[int]
    previous = ""
    for number, line in prose:
        if not line.lstrip().startswith("|"):
            column = None
            previous = line
            continue
        if _TABLE_RULE.match(line.strip()):
            header = _cells(previous)
            column = header.index("Trailgrep") if "Trailgrep" in header else None
            continue
        previous = line
        if column is None:
            continue
        cells = _cells(line)
        if column >= len(cells):
            continue
        for code in _CODE_SPAN.findall(cells[column]):
            if code.startswith("-") or code in _NOT_QUERIES:
                continue
            problem = _parse_query(code)
            if problem is not None and _parse_query("* | " + code) is not None:
                failures.append((name, number, "`%s` does not parse: %s" % (code, problem[1])))
    return failures


def _one_line(error: Exception) -> str:
    return " ".join(str(error).split())


def render(failures: List[Failure]) -> str:
    return "\n".join("%s:%d: %s" % failure for failure in failures)


def parser_ready() -> bool:
    """True when `trailgrep.query.parser` imports and already defines `parse`.

    The parser is written in pieces, so the module can exist before `parse` does.
    """
    try:
        import trailgrep.query.parser as parser
    except Exception:
        return False
    return callable(getattr(parser, "parse", None))


def require_parser() -> None:
    pytest.importorskip("trailgrep.query.parser")
    if not parser_ready():
        pytest.skip("trailgrep.query.parser does not define parse() yet")


# ---------------------------------------------------------------------------- tests

FILES = site_files()
IDS = [os.path.relpath(path, SITE) for path in FILES]


def test_docs_site_has_pages():
    if not os.path.isdir(SITE):
        pytest.skip("docs/site does not exist yet")
    assert FILES, "no Markdown files under docs/site"


@pytest.mark.parametrize("path", FILES, ids=IDS)
def test_front_matter(path):
    failures = check_front_matter(path)
    assert not failures, "\n" + render(failures)


@pytest.mark.parametrize("path", FILES, ids=IDS)
def test_relative_links(path):
    failures = check_links(path)
    assert not failures, "\n" + render(failures)


@pytest.mark.parametrize("path", FILES, ids=IDS)
def test_yaml_blocks_are_valid(path):
    failures = check_yaml_blocks(path, parse_queries=False)
    assert not failures, "\n" + render(failures)


@pytest.mark.parametrize("path", FILES, ids=IDS)
def test_query_blocks_parse(path):
    require_parser()
    failures = check_query_blocks(path)
    assert not failures, "\n" + render(failures)


@pytest.mark.parametrize("path", FILES, ids=IDS)
def test_rule_queries_parse(path):
    require_parser()
    structural = set(check_yaml_blocks(path, parse_queries=False))
    failures = [item for item in check_yaml_blocks(path) if item not in structural]
    assert not failures, "\n" + render(failures)


@pytest.mark.parametrize("path", FILES, ids=IDS)
def test_translation_tables_parse(path):
    require_parser()
    failures = check_translation_tables(path)
    assert not failures, "\n" + render(failures)


# ------------------------------------------------- the checks themselves are tested


def _page(tmp_path, monkeypatch, relative: str, text: str) -> str:
    """Write a page under a temporary docs root and point the checks at that root."""
    module = sys.modules[__name__]
    monkeypatch.setattr(module, "ROOT", str(tmp_path))
    monkeypatch.setattr(module, "SITE", os.path.join(str(tmp_path), "docs", "site"))
    path = os.path.join(str(tmp_path), "docs", "site", relative)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


_FRONT = "---\ntitle: T\ndescription: D.\norder: 1\n---\n\n"


def test_check_reports_missing_front_matter(tmp_path, monkeypatch):
    path = _page(tmp_path, monkeypatch, "query/a.md", "# No front matter\n")
    assert check_front_matter(path) == [
        ("docs/site/query/a.md", 1, "no front matter: the page must start with a --- block")
    ]


def test_check_reports_missing_keys(tmp_path, monkeypatch):
    path = _page(tmp_path, monkeypatch, "query/a.md", "---\ntitle: T\norder: one\n---\n")
    messages = [message for _, _, message in check_front_matter(path)]
    assert "front matter is missing `description`" in messages
    assert any("`order` must be a number" in message for message in messages)


def test_check_use_case_pages_need_summary_and_persona(tmp_path, monkeypatch):
    path = _page(tmp_path, monkeypatch, "use-cases/a.md", _FRONT)
    messages = [message for _, _, message in check_front_matter(path)]
    assert messages == [
        "use-case front matter is missing `summary`",
        "use-case front matter is missing `persona`",
    ]
    index = _page(tmp_path, monkeypatch, "use-cases/index.md", _FRONT)
    assert check_front_matter(index) == []


def test_check_links(tmp_path, monkeypatch):
    _page(tmp_path, monkeypatch, "query/exists.md", _FRONT)
    text = _FRONT + "\n".join([
        "See [one](exists.md), [two](exists.md#part) and [web](https://example.com/x.md).",
        "Broken: [three](missing.md).",
        "```text",
        "[inside a fence](also-missing.md)",
        "```",
        "Code `[four](missing-too.md)` is ignored, [five](/absolute.md) is not.",
        "Up and over: [six](../overview/gone.md).",
    ])
    path = _page(tmp_path, monkeypatch, "query/a.md", text)
    assert check_links(path) == [
        ("docs/site/query/a.md", 8, "link `missing.md` points at a file that does not exist"),
        ("docs/site/query/a.md", 12, "link `/absolute.md` is absolute; use a relative path"),
        ("docs/site/query/a.md", 13,
         "link `../overview/gone.md` points at a file that does not exist"),
    ]


def test_check_query_blocks(tmp_path, monkeypatch):
    require_parser()
    text = _FRONT + "\n".join([
        "```query",
        "_type=aws:cloudtrail eventName=ConsoleLogin",
        "| stats count() by sourceIPAddress",
        "```",
        "",
        "```query",
        "_type=aws:cloudtrail",
        "| stats count( by sourceIPAddress",
        "```",
        "",
        "```query",
        "```",
    ])
    path = _page(tmp_path, monkeypatch, "query/a.md", text)
    failures = check_query_blocks(path)
    assert [(line, message.split(":")[0]) for _, line, message in failures] == [
        (14, "query does not parse"),
        (18, "empty query block"),
    ]


def test_check_yaml_blocks(tmp_path, monkeypatch):
    require_parser()
    text = _FRONT + "\n".join([
        "```yaml",
        "id: a.good-rule",
        "name: Good",
        "severity: high",
        "query: |",
        "  _type=okta:system outcome.result=FAILURE",
        "window: 10m",
        "every: 1m",
        "```",
        "",
        "```yaml",
        "id: A Bad Rule",
        "severity: urgent",
        "query: |",
        "  _type=okta:system | stats count( by actor.alternateId",
        "window: 1m",
        "every: 5m",
        "```",
        "",
        "```yaml",
        "key: [unclosed",
        "```",
        "",
        "```yaml",
        "listen: 127.0.0.1:8280",
        "```",
    ])
    path = _page(tmp_path, monkeypatch, "detections/a.md", text)
    messages = [(line, message) for _, line, message in check_yaml_blocks(path)]
    assert (18, "rule is missing required field `name`") in messages
    assert (18, "rule id `A Bad Rule` must match [a-z0-9._-]+") in messages
    assert (19, "unknown severity `urgent`") in messages
    assert (23, "`every` must not exceed `window`") in messages
    assert any(
        line == 20 and message.startswith("rule query does not parse")
        for line, message in messages
    )
    assert any(
        line == 27 and message.startswith("yaml block is not valid YAML")
        for line, message in messages
    )
    lines = sorted(set(line for line, _ in messages))
    assert lines == [18, 19, 20, 23, 27], "the good rule and the plain config must pass"


def test_check_translation_tables(tmp_path, monkeypatch):
    require_parser()
    text = _FRONT + "\n".join([
        "| SPL | Trailgrep | Note |",
        "|---|---|---|",
        "| `stats count by a` | `stats count() by a` | fine |",
        "| `NOT a=*` | `not a:*` | fine |",
        "| `earliest=-1h` | `--start -1h` | a flag, skipped |",
        "| `stats count by a` | `stats count( by a` | broken |",
        "",
        "| Other | Table |",
        "|---|---|",
        "| `not ( a query` | `also not ( a query` |",
    ])
    path = _page(tmp_path, monkeypatch, "use-cases/a.md", text)
    failures = check_translation_tables(path)
    assert [line for _, line, _ in failures] == [12]


def all_failures() -> List[Failure]:
    """Every failure in every page; query checks are left out if the parser is missing."""
    have_parser = parser_ready()
    failures = []  # type: List[Failure]
    for path in site_files():
        failures.extend(check_front_matter(path))
        failures.extend(check_links(path))
        failures.extend(check_yaml_blocks(path, parse_queries=have_parser))
        if have_parser:
            failures.extend(check_query_blocks(path))
            failures.extend(check_translation_tables(path))
    return failures


if __name__ == "__main__":
    found = all_failures()
    print(render(found) if found else "no failures in %d pages" % len(site_files()))
    sys.exit(1 if found else 0)
