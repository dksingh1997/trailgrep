"""Proves the examples in `docs/site/query/`.

Four checks:

1. Every fenced block tagged `trailgrep` parses with `trailgrep.query.parse`.
2. Every `trailgrep` block that is directly followed by a block tagged `result` is run over
   the data set in `docs_query_data.py` (a `FakeEngine`, the real executor) and what comes
   back is compared, character for character, with the printed result.
3. Every scalar function, aggregate and stage the parser accepts is documented, and the
   pages name none that does not exist.

4. Every block tagged `invalid` is refused, with exactly the message in the block tagged
   `error` that follows it (a long message may be wrapped over several lines).

Failures are reported as `file:line: message`.

The `result` block
------------------

A table result is printed as its header and rows, columns padded and two spaces apart:

    sourceIPAddress  count
    198.51.100.7     1

An event result starts with `N events` (or `1 event`). An optional second line names
field paths; each event then gives one row with the leaves of those paths, newest first:

    2 events
    _time                     eventName
    2026-12-20T09:07:45.000Z  StopLogging

A last line `meta: exact=true pushdown=false` checks fields of the result's `meta`.

Cells: `null`, `true`, `false`, numbers as Python writes them, text as it is (as a JSON
string when it is empty or holds leading, trailing or double spaces), lists and objects
as JSON.

Writing a new example: put `?` in the result block (or `? events` and the field line),
then run this file to fill it in, and read what it wrote before you keep it:

    /usr/bin/python3 tests/docs/test_docs_query_examples.py --fill

`--fill` only replaces blocks that hold `?`. It never changes a stated result.
"""

import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PAGES = os.path.join(ROOT, "docs", "site", "query")
for _path in (os.path.join(ROOT, "src"), HERE):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import docs_query_data as data  # noqa: E402

_FENCE = re.compile(r"^(\s*)(`{3,}|~{3,})\s*([A-Za-z0-9_+-]*)\s*$")
_COLUMN_GAP = re.compile(r" {2,}")
_EVENT_COUNT = re.compile(r"(\d+|\?) events?\Z")
_META = re.compile(r"meta:\s*(.*)\Z")

Failure = Tuple[str, int, str]


class Block(object):
    """One fenced block: its tag, the line numbers of its fences and its text."""

    def __init__(self, lang: str, opened: int, closed: int, text: str) -> None:
        self.lang = lang
        self.opened = opened      # 1-based line of the opening fence
        self.closed = closed      # 1-based line of the closing fence
        self.line = opened + 1    # first line of the content
        self.text = text


def page_files() -> List[str]:
    if not os.path.isdir(PAGES):
        return []
    found = []
    for folder, dirs, names in os.walk(PAGES):
        dirs[:] = sorted(d for d in dirs if not d.startswith(("_", ".")))
        found.extend(os.path.join(folder, name) for name in names if name.endswith(".md"))
    return sorted(found)


def rel(path: str) -> str:
    return os.path.relpath(path, ROOT)


def read_lines(path: str) -> List[str]:
    with open(path, encoding="utf-8") as handle:
        return handle.read().split("\n")


def scan(lines: List[str]) -> Tuple[List[Block], List[Tuple[int, str]]]:
    """The fenced blocks of a page and its prose lines as `(line number, text)`."""
    blocks = []  # type: List[Block]
    prose = []  # type: List[Tuple[int, str]]
    fence = None  # type: Optional[str]
    lang, opened, indent = "", 0, 0
    buffer = []  # type: List[str]
    for index, line in enumerate(lines):
        match = _FENCE.match(line)
        if fence is None:
            if match:
                indent, fence, lang = len(match.group(1)), match.group(2), match.group(3).lower()
                opened, buffer = index + 1, []
            else:
                prose.append((index + 1, line))
            continue
        if match and not match.group(3) and match.group(2)[0] == fence[0] \
                and len(match.group(2)) >= len(fence):
            blocks.append(Block(lang, opened, index + 1, "\n".join(buffer)))
            fence = None
        else:
            buffer.append(line[indent:] if line[:indent].strip() == "" else line)
    if fence is not None:
        blocks.append(Block(lang, opened, len(lines) + 1, "\n".join(buffer)))
    return blocks, prose


def examples(path: str) -> List[Tuple[Block, Optional[Block]]]:
    """Each `trailgrep` block of a page with the `result` block that directly follows it
    (only blank lines between them), or None."""
    lines = read_lines(path)
    blocks, _ = scan(lines)
    found = []
    for position, block in enumerate(blocks):
        if block.lang != "trailgrep":
            continue
        result = None
        if position + 1 < len(blocks) and blocks[position + 1].lang == "result":
            follower = blocks[position + 1]
            between = lines[block.closed:follower.opened - 1]
            if all(not line.strip() for line in between):
                result = follower
        found.append((block, result))
    return found


# --------------------------------------------------------------------------- rendering


def cell(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        plain = value and value == value.strip() and "  " not in value and "\n" not in value
        return value if plain else json.dumps(value, ensure_ascii=False)
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def grid(columns: List[str], rows: List[List[Any]]) -> List[str]:
    table = [list(columns)] + [[cell(value) for value in row] for row in rows]
    widths = [max(len(row[index]) for row in table) for index in range(len(columns))]
    return [("  ".join(text.ljust(width) for text, width in zip(row, widths))).rstrip()
            for row in table]


def _leaves(event: Dict[str, Any], path: str) -> Any:
    from trailgrep.query.predicate import field_leaves
    found = field_leaves(path)(event)
    if not found:
        return None
    return found[0] if len(found) == 1 else found


def render(result: Any, expected: str) -> str:
    """What the result block should hold for this result. `expected` is the block as
    written; it chooses the event fields to show and the `meta` fields to check."""
    wanted = [line.rstrip() for line in expected.strip("\n").split("\n")]
    meta_line = None
    if wanted and _META.match(wanted[-1].strip()):
        meta_line = wanted.pop().strip()
    lines = []  # type: List[str]
    if result.columns is not None:
        lines = grid(list(result.columns), [list(row) for row in (result.rows or [])])
    else:
        events = list(result.events or [])
        lines.append("%d event%s" % (len(events), "" if len(events) == 1 else "s"))
        header = wanted[1].strip() if len(wanted) > 1 else ""
        if header:
            fields = _COLUMN_GAP.split(header)
            lines.extend(grid(fields, [[_leaves(event, name) for name in fields]
                                       for event in events]))
    if meta_line is not None:
        shown = []
        # `name=value` pairs; a value in brackets (the notes) may hold spaces.
        for name in re.findall(r"(\w+)=(?:\[.*?\](?=\s|\Z)|\S*)",
                               _META.match(meta_line).group(1)):
            shown.append("%s=%s" % (name, cell(result.meta.get(name))))
        lines.append("meta: " + " ".join(shown))
    return "\n".join(lines)


def normal(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.strip("\n").split("\n"))


_ENGINE = []  # type: List[Any]


def run(text: str) -> Any:
    if not _ENGINE:
        _ENGINE.append(data.build_engine())
    return data.run(text, _ENGINE[0])


def is_placeholder(text: str) -> bool:
    first = text.strip().split("\n")[0].strip() if text.strip() else ""
    return first == "?" or first.startswith("? event")


# --------------------------------------------------------------------------- checks


def check_parse(path: str) -> List[Failure]:
    from trailgrep.query import QueryError, parse
    failures = []  # type: List[Failure]
    for block, _ in examples(path):
        if not block.text.strip():
            failures.append((rel(path), block.line, "empty trailgrep block"))
            continue
        try:
            parse(block.text)
        except QueryError as error:
            offset = error.position if error.position is not None else 0
            line = block.line + block.text.count("\n", 0, min(offset, len(block.text)))
            failures.append((rel(path), line, "does not parse: %s" % error.message))
        except Exception as error:  # a parser crash is a failure of the example too
            failures.append((rel(path), block.line, "%s: %s" % (type(error).__name__, error)))
    return failures


def check_results(path: str) -> List[Failure]:
    failures = []  # type: List[Failure]
    for block, result in examples(path):
        if result is None:
            continue
        if is_placeholder(result.text):
            failures.append((rel(path), result.line, "the result block still holds `?`; "
                             "run this test file with --fill and read what it writes"))
            continue
        try:
            actual = render(run(block.text), result.text)
        except Exception as error:
            failures.append((rel(path), block.line, "does not run: %s: %s"
                             % (type(error).__name__, error)))
            continue
        if actual != normal(result.text):
            failures.append((rel(path), result.line, "the printed result is not what the "
                             "query returns.\n--- printed\n%s\n--- returned\n%s"
                             % (normal(result.text), actual)))
    return failures


def refusals(path: str) -> List[Tuple[Block, Optional[Block]]]:
    """Each block tagged `invalid` (a query that is refused) with the block tagged `error`
    that directly follows it."""
    blocks, _ = scan(read_lines(path))
    found = []
    for position, block in enumerate(blocks):
        if block.lang != "invalid":
            continue
        message = None
        if position + 1 < len(blocks) and blocks[position + 1].lang == "error":
            message = blocks[position + 1]
        found.append((block, message))
    return found


def refusal_of(text: str) -> Optional[str]:
    """The message a query is refused with, when it is parsed and run the way the server
    does it, or None when it runs."""
    try:
        run(text)
    except Exception as error:  # noqa: BLE001 - the message is what is being checked
        return str(error)
    return None


def check_refusals(path: str) -> List[Failure]:
    """An `invalid` block must be refused, with exactly the message printed after it."""
    failures = []  # type: List[Failure]
    for block, message in refusals(path):
        actual = refusal_of(block.text)
        if actual is None:
            failures.append((rel(path), block.line, "is tagged `invalid` but runs"))
        elif message is None:
            failures.append((rel(path), block.line, "has no `error` block after it; the "
                             "message is:\n%s" % actual))
        elif " ".join(message.text.split()) != " ".join(actual.split()):
            failures.append((rel(path), message.line, "the printed message is not the one "
                             "the query is refused with.\n--- printed\n%s\n--- returned\n%s"
                             % (message.text.strip(), actual)))
    return failures


def show(failures: List[Failure]) -> str:
    return "\n".join("%s:%d: %s" % failure for failure in failures)


# --------------------------------------------------------------------------- coverage
# Where each kind of word is documented:
#
# - stages: `pipeline.md`, in a heading (`## `stats``) or in the first cell of a table whose
#   first column is headed `Stage`;
# - scalar functions: `functions.md`, in a `###` heading (`### `lower(s)``) or in the first
#   cell of a table whose first column is headed `Alias`;
# - aggregates: `aggregations.md`, in a `###` heading or an `Alias` table.

_CODE_SPAN = re.compile(r"`([^`\n]+)`")
_HEADING = re.compile(r"^(#{2,4})\s+(.*)$")
_TABLE_RULE = re.compile(r"^\|?\s*:?-{3,}")
_CALL = re.compile(r"(?<![A-Za-z0-9_.$\\])([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\(")
_PIPE_WORD = re.compile(r"^\|\s*([A-Za-z_][A-Za-z0-9_]*)")
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
#: Call-like words in code spans that are not query language: Python and API names.
NOT_QUERY_LANGUAGE = frozenset([
    "parse", "execute", "run_stages", "compile_predicate", "flatten", "tokenize",
])
#: Pages whose code spans quote other products' languages.
FOREIGN_PAGES = frozenset(["migrating.md"])


def _first_word(span: str) -> Optional[str]:
    match = _WORD.match(span.strip())
    return match.group(0) if match else None


def _cells(line: str) -> List[str]:
    """Split a table row the way the site builder does: `\\|` is a literal pipe, and so is
    a pipe inside a code span."""
    text = line.strip()
    if text.startswith("|"):
        text = text[1:]
    if text.endswith("|") and not text.endswith("\\|"):
        text = text[:-1]
    cells, current, in_code, position = [], [], False, 0  # type: ignore
    while position < len(text):
        char = text[position]
        if char == "\\" and text[position + 1:position + 2] == "|":
            current.append("|")
            position += 2
            continue
        if char == "`":
            in_code = not in_code
        if char == "|" and not in_code:
            cells.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        position += 1
    cells.append("".join(current).strip())
    return cells


def documented_names(path: str, table_header: str) -> List[Tuple[int, str]]:
    """`(line, name)` for every word a reference page documents: the first word of each
    code span in a heading, and of each code span in the first cell of a table whose
    first column is headed `table_header`."""
    _, prose = scan(read_lines(path))
    found = []  # type: List[Tuple[int, str]]
    in_table = False
    previous = ""
    for number, line in prose:
        heading = _HEADING.match(line)
        if heading:
            for span in _CODE_SPAN.findall(heading.group(2)):
                name = _first_word(span)
                if name:
                    found.append((number, name))
        if not line.lstrip().startswith("|"):
            in_table = False
            previous = line
            continue
        if _TABLE_RULE.match(line.strip()):
            header = _cells(previous)
            in_table = bool(header) and header[0] == table_header
            continue
        previous = line
        if in_table:
            for span in _CODE_SPAN.findall(_cells(line)[0]):
                name = _first_word(span)
                if name:
                    found.append((number, name))
    return found


def vocabulary() -> Dict[str, Any]:
    from trailgrep.query import parser
    percentiles = set(["median", "p50", "p90", "p95", "p99"])
    return {
        "stages": set(parser._STAGES),
        "functions": set(parser.KNOWN_FUNCTIONS) | set(parser.FUNCTION_ALIASES),
        "aggregates": set(parser.AGG_FUNCTIONS) | set(parser.AGG_ALIASES) | percentiles,
        "resolve_aggregate": parser._resolve_agg,
        "tables": set(["toscalar", "lookuptable", "lookuptable.read"]),
    }


def check_reference(page: str, kind: str, table_header: str,
                    extra: Tuple[str, ...] = ()) -> List[Failure]:
    """Both directions for one reference page: everything the parser accepts is there,
    and everything there is accepted by the parser."""
    path = os.path.join(PAGES, page)
    if not os.path.isfile(path):
        return [(rel(path), 1, "the page does not exist")]
    words = vocabulary()
    wanted = words[kind]
    found = documented_names(path, table_header)
    names = set(name for _, name in found)
    failures = [(rel(path), 1, "`%s` is accepted by the parser but not documented here" % name)
                for name in sorted(wanted - names)]
    for line, name in found:
        known = name in wanted or name in extra
        if kind == "aggregates" and not known:
            known = words["resolve_aggregate"](name.lower()) is not None
        if not known:
            failures.append((rel(path), line, "`%s` is documented but the parser does not "
                             "accept it" % name))
    return failures


def check_names(path: str) -> List[Failure]:
    """Every call-like word and every `| stage` in the code spans of a page's prose must be
    something the parser accepts."""
    if os.path.basename(path) in FOREIGN_PAGES:
        return []
    words = vocabulary()
    callable_names = (words["functions"] | words["aggregates"] | words["stages"]
                      | words["tables"] | NOT_QUERY_LANGUAGE)
    _, prose = scan(read_lines(path))
    failures = []  # type: List[Failure]
    for number, line in prose:
        for span in _CODE_SPAN.findall(line.replace("\\|", "|")):
            stage = _PIPE_WORD.match(span.strip())
            if stage and stage.group(1).lower() not in words["stages"]:
                failures.append((rel(path), number, "`| %s` is not a stage" % stage.group(1)))
            for name in _CALL.findall(span):
                lowered = name.lower()
                if lowered in callable_names or words["resolve_aggregate"](lowered) is not None:
                    continue
                failures.append((rel(path), number, "`%s(` is not a function, an aggregate or "
                                 "a stage of the query language" % name))
    return failures


# --------------------------------------------------------------------------- profile table

PROFILE_HEADER = ["Query", "full", "lean", "compact"]
_ENGINES = {}  # type: Dict[str, Any]


def answered_by(text: str, profile: str) -> str:
    """`engine` when the engine answers the query alone on an index of this profile,
    `reads rows` when the gateway has to read the matching events."""
    if profile not in _ENGINES:
        _ENGINES[profile] = data.build_engine(profile)
    from trailgrep.query import ast, parse
    result = data.run(text, _ENGINES[profile])
    stages = parse(text).stages
    # Without a stage, or with `head` alone, the engine hands back the events to show
    # when its filter is exact. Any other pipeline needs the engine to compute the first
    # stage; otherwise the gateway reads every matching event.
    plain = not stages or (len(stages) == 1 and isinstance(stages[0], ast.Head))
    alone = result.meta["exact"] if plain else result.meta["pushdown"]
    return "engine" if alone else "reads rows"


def check_profile_table(path: str) -> List[Failure]:
    """Check the table headed `Query | full | lean | compact`: each cell says who answers
    the query in the first cell on an index of that profile."""
    _, prose = scan(read_lines(path))
    failures = []  # type: List[Failure]
    rows = 0
    in_table = False
    previous = ""
    for number, line in prose:
        if not line.lstrip().startswith("|"):
            in_table = False
            previous = line
            continue
        if _TABLE_RULE.match(line.strip()):
            in_table = _cells(previous) == PROFILE_HEADER
            continue
        previous = line
        if not in_table:
            continue
        cells = _cells(line)
        spans = _CODE_SPAN.findall(cells[0])
        if not spans or len(cells) != 4:
            failures.append((rel(path), number, "a row needs a query in backticks and three "
                             "answers"))
            continue
        rows += 1
        for profile, stated in zip(PROFILE_HEADER[1:], cells[1:]):
            actual = answered_by(spans[0], profile)
            if actual != stated:
                failures.append((rel(path), number, "`%s` on a %s index: the page says `%s`, "
                                 "the executor says `%s`" % (spans[0], profile, stated, actual)))
    if not rows:
        failures.append((rel(path), 1, "no table headed %s" % " | ".join(PROFILE_HEADER)))
    return failures


# --------------------------------------------------------------------------- tests

FILES = page_files()
IDS = [os.path.relpath(path, PAGES) for path in FILES]


def test_docs_query_section_has_every_page():
    wanted = ["index.md", "search.md", "fields.md", "boolean.md", "time.md", "pipeline.md",
              "aggregations.md", "functions.md", "regex.md", "lookups.md", "joins.md",
              "indexes.md", "saved-and-jobs.md", "performance.md", "errors.md", "cookbook.md",
              "cheat-sheet.md"]
    missing = [name for name in wanted if not os.path.isfile(os.path.join(PAGES, name))]
    assert not missing, "pages missing from docs/site/query: %s" % ", ".join(missing)


@pytest.mark.parametrize("path", FILES, ids=IDS)
def test_docs_query_blocks_parse(path):
    failures = check_parse(path)
    assert not failures, "\n" + show(failures)


@pytest.mark.parametrize("path", FILES, ids=IDS)
def test_docs_query_results_are_what_the_query_returns(path):
    failures = check_results(path)
    assert not failures, "\n" + show(failures)


@pytest.mark.parametrize("path", FILES, ids=IDS)
def test_docs_query_pages_name_only_real_functions_and_stages(path):
    failures = check_names(path)
    assert not failures, "\n" + show(failures)


def test_docs_query_refused_queries_are_refused_with_the_printed_message():
    failures = []  # type: List[Failure]
    for path in page_files():
        failures.extend(check_refusals(path))
    assert not failures, show(failures)


def test_docs_query_every_stage_is_documented():
    failures = check_reference("pipeline.md", "stages", "Stage")
    assert not failures, "\n" + show(failures)


def test_docs_query_every_function_is_documented():
    failures = check_reference("functions.md", "functions", "Alias", extra=("toscalar",))
    assert not failures, "\n" + show(failures)


def test_docs_query_every_function_has_an_example_that_runs():
    """Each scalar function is called in at least one example on its reference page whose
    result is printed, so its behaviour is shown and checked."""
    import dataclasses
    from trailgrep.query import ast, parse
    from trailgrep.query.parser import KNOWN_FUNCTIONS

    def calls(node, found):
        if isinstance(node, (tuple, list)):
            for item in node:
                calls(item, found)
        elif dataclasses.is_dataclass(node) and not isinstance(node, type):
            if isinstance(node, ast.Call):
                found.add(node.name)
            if isinstance(node, ast.ToScalar):
                found.add("toscalar")
            for spec in dataclasses.fields(node):
                calls(getattr(node, spec.name), found)

    used = set()  # type: set
    for block, result in examples(os.path.join(PAGES, "functions.md")):
        if result is not None:
            calls(parse(block.text), used)
    missing = sorted((set(KNOWN_FUNCTIONS) | set(["toscalar"])) - used)
    assert not missing, "no example with a result on functions.md calls: %s" % ", ".join(missing)


def test_docs_query_every_aggregate_is_documented():
    failures = check_reference("aggregations.md", "aggregates", "Alias")
    assert not failures, "\n" + show(failures)


def test_docs_query_profile_table_matches_the_executor():
    failures = check_profile_table(os.path.join(PAGES, "performance.md"))
    assert not failures, "\n" + show(failures)


def test_docs_query_example_counts():
    """The section keeps its promises: a cookbook of at least forty queries, and results
    that are run, not just parsed."""
    parsed = sum(len(examples(path)) for path in FILES)
    executed = sum(1 for path in FILES for _, result in examples(path) if result is not None)
    cookbook = len(examples(os.path.join(PAGES, "cookbook.md")))
    assert cookbook >= 40, "the cookbook has %d queries" % cookbook
    assert executed >= 100 and parsed >= 200, (parsed, executed)


# ------------------------------------------------- the checks themselves are tested


def _page(tmp_path, monkeypatch, name: str, text: str) -> str:
    module = sys.modules[__name__]
    monkeypatch.setattr(module, "ROOT", str(tmp_path))
    monkeypatch.setattr(module, "PAGES", os.path.join(str(tmp_path), "docs", "site", "query"))
    path = os.path.join(str(tmp_path), "docs", "site", "query", name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def test_docs_query_check_reports_a_block_that_does_not_parse(tmp_path, monkeypatch):
    path = _page(tmp_path, monkeypatch, "a.md", "\n".join([
        "```trailgrep", "eventName=ConsoleLogin", "| stats count() by sourceIPAddress", "```", "",
        "```trailgrep", "eventName=ConsoleLogin", "| stats count( by sourceIPAddress", "```", "",
        "```trailgrep", "* | frobnicate 3", "```",
    ]))
    failures = check_parse(path)
    assert [(name, line) for name, line, _ in failures] == [
        ("docs/site/query/a.md", 8), ("docs/site/query/a.md", 12)]
    assert "unknown stage" in failures[1][2]


def test_docs_query_check_compares_table_event_and_meta_results(tmp_path, monkeypatch):
    path = _page(tmp_path, monkeypatch, "a.md", "\n".join([
        "```trailgrep", "eventName=ConsoleLogin | stats count() as n by sourceIPAddress", "```",
        "", "```result",
        "sourceIPAddress  n", "198.51.100.7     1", "203.0.113.50     4", "203.0.113.77     1",
        "meta: pushdown=true", "```", "",
        "```trailgrep", "eventName=StopLogging", "```",
        "```result", "1 event", "_time                 userIdentity.userName",
        "2026-12-20T09:07:45Z  bob", "```", "",
        "```trailgrep", "eventName=StopLogging", "```",
        "```result", "2 events", "```", "",
        "```trailgrep", "eventName=StopLogging | count", "```",
        "Text in between: the block below is not a result of the query above.",
        "```result", "count", "99", "```", "",
        "```trailgrep", "eventName=StopLogging | count", "```",
        "```result", "?", "```",
    ]))
    failures = check_results(path)
    assert [line for _, line, _ in failures] == [26, 42]
    assert "1 event" in failures[0][2] and "still holds `?`" in failures[1][2]


def test_docs_query_check_finds_undocumented_and_invented_names(tmp_path, monkeypatch):
    _page(tmp_path, monkeypatch, "functions.md", "\n".join([
        "### `lower(s)`", "", "### `uppercase(s)`", "",
        "| Alias | Same as |", "|---|---|", "| `math.abs(x)` | `abs(x)` |",
    ]))
    failures = check_reference("functions.md", "functions", "Alias")
    messages = [message for _, _, message in failures]
    assert "`upper` is accepted by the parser but not documented here" in messages
    assert "`uppercase` is documented but the parser does not accept it" in messages
    assert not any("`lower`" in message or "`math.abs`" in message for message in messages)

    path = _page(tmp_path, monkeypatch, "b.md", "\n".join([
        "Use `lower(s)`, `p95(f)` and `| stats count()`, never `strlen(s)` or `| chart x`.",
        "```text", "strlen(s) inside a fence is not checked", "```",
    ]))
    assert [message for _, _, message in check_names(path)] == [
        "`strlen(` is not a function, an aggregate or a stage of the query language",
        "`| chart` is not a stage"]


def test_docs_query_check_profile_table(tmp_path, monkeypatch):
    path = _page(tmp_path, monkeypatch, "performance.md", "\n".join([
        "| Query | full | lean | compact |", "|---|---|---|---|",
        "| `eventName=ConsoleLogin \\| count` | engine | engine | engine |",
        "| `_index=cloudtrail readOnly:true \\| count` | engine | engine | reads rows |",
        "| `_index=cloudtrail \\| eval x = 1 \\| count` | ? | ? | reads rows |",
    ]))
    failures = check_profile_table(path)
    assert [line for _, line, _ in failures] == [4, 5, 5]
    assert "on a lean index" in failures[0][2]
    assert fill_profile_table(path) == 1
    assert read_lines(path)[4] == ("| `_index=cloudtrail \\| eval x = 1 \\| count` "
                                   "| reads rows | reads rows | reads rows |")
    assert [line for _, line, _ in check_profile_table(path)] == [4]


# --------------------------------------------------------------------------- --fill


def fill(path: str) -> int:
    """Replace every result block that holds `?` with what its query returns."""
    lines = read_lines(path)
    changed = 0
    for block, result in reversed(examples(path)):
        if result is None or not is_placeholder(result.text):
            continue
        try:
            text = render(run(block.text), result.text.replace("? event", "0 event", 1))
        except Exception as error:
            text = "ERROR %s: %s" % (type(error).__name__, error)
        lines[result.opened:result.closed - 1] = text.split("\n")
        changed += 1
    if changed:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
    return changed


def fill_profile_table(path: str) -> int:
    """Replace every `?` cell of a table headed `Query | full | lean | compact` with what
    the executor says for that query on an index of that profile."""
    lines = read_lines(path)
    changed = 0
    in_table = False
    previous = ""
    for index, line in enumerate(lines):
        if not line.lstrip().startswith("|"):
            in_table = False
            previous = line
            continue
        if _TABLE_RULE.match(line.strip()):
            in_table = _cells(previous) == PROFILE_HEADER
            continue
        previous = line
        cells = _cells(line)
        spans = _CODE_SPAN.findall(cells[0]) if cells else []
        if not in_table or not spans or len(cells) != 4 or "?" not in cells[1:]:
            continue
        answers = [answered_by(spans[0], profile) if stated == "?" else stated
                   for profile, stated in zip(PROFILE_HEADER[1:], cells[1:])]
        # The three answers hold no pipe, so the query cell is what stands before them.
        head = re.match(r"^(.*?)\s*(?:\|[^|]*){3}\|\s*$", line).group(1)
        lines[index] = "%s | %s |" % (head, " | ".join(answers))
        changed += 1
    if changed:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
    return changed


def fill_refusals(path: str) -> int:
    """Replace every `error` block that holds only `?` with the message its query is
    refused with, wrapped to the width of the page."""
    import textwrap
    lines = read_lines(path)
    changes = []
    for block, message in refusals(path):
        actual = refusal_of(block.text)
        if message is not None and message.text.strip() == "?" and actual is not None:
            changes.append((message, textwrap.wrap(actual, 88, break_long_words=False,
                                                   break_on_hyphens=False)))
    for message, text in sorted(changes, key=lambda item: -item[0].opened):
        lines[message.opened:message.closed - 1] = text
    if changes:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
    return len(changes)


if __name__ == "__main__":
    if "--fill" in sys.argv[1:]:
        for page in page_files():
            count = fill(page) + fill_refusals(page) + fill_profile_table(page)
            if count:
                print("%s: filled %d result block%s" % (rel(page), count,
                                                        "" if count == 1 else "s"))
        sys.exit(0)
    found = []  # type: List[Failure]
    for page in page_files():
        found.extend(check_parse(page))
        found.extend(check_results(page))
        found.extend(check_refusals(page))
        found.extend(check_names(page))
    print(show(found) if found else "no failures in %d pages" % len(page_files()))
    sys.exit(1 if found else 0)
