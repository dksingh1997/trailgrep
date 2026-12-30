"""The migration guide shows what the translators really write.

Every row of the translation tables and every worked example in
`docs/site/query/migrating.md` is run through the translator here, so the page cannot
drift away from the code.
"""

import os
import re

import pytest

from trailgrep.query import parse
from trailgrep.translate import translate

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PAGE = os.path.join(ROOT, "docs", "site", "query", "migrating.md")
CODE = re.compile(r"`([^`]+)`")

#: Section heading -> (language, table kind). A "filter" row is a whole filter; a
#: "stage" row is one command, translated after a filter.
TABLES = {
    ("From SPL", "Search terms"): ("spl", "filter"),
    ("From SPL", "Commands"): ("spl", "stage"),
    ("From SPL", "Eval and where expressions"): ("spl", "stage"),
    ("From pipeline queries using %ingest", "Filters"): ("scanner", "filter"),
    ("From pipeline queries using %ingest", "Stages"): ("scanner", "stage"),
}


def _lines():
    with open(PAGE, encoding="utf-8") as handle:
        return handle.read().split("\n")


def _sections():
    """`(h2, h3, lines)` for each `###` section of the page, fences kept whole."""
    h2 = h3 = None
    body = []
    fenced = False
    for line in _lines():
        if line.startswith("```"):
            fenced = not fenced
        if not fenced and line.startswith("## "):
            if h3 is not None:
                yield h2, h3, body
            h2, h3, body = line[3:].strip(), None, []
        elif not fenced and line.startswith("### "):
            if h3 is not None:
                yield h2, h3, body
            h3, body = line[4:].strip(), []
        else:
            body.append(line)
    if h3 is not None:
        yield h2, h3, body


def _cells(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def table_rows():
    rows = []
    for h2, h3, body in _sections():
        if (h2, h3) not in TABLES:
            continue
        language, kind = TABLES[(h2, h3)]
        for line in body:
            if not line.startswith("| `"):
                continue
            cells = _cells(line)
            source = CODE.findall(cells[0])[0]
            rows.append((language, kind, source, cells[0], CODE.findall(cells[1])))
    return rows


def _lead(language, source, cell):
    """What stands in front of a stage so that it means what the row says."""
    if language == "spl":
        if source.startswith("search "):
            return "index=web | stats count by host | "
        return "index=web | "
    if "@q." in source or "after an aggregation" in cell:
        return "* | count by host | "
    return "* | "


ROWS = table_rows()


def test_the_page_has_the_tables():
    kinds = set((language, kind) for language, kind, _source, _cell, _spans in ROWS)
    assert kinds == set(TABLES.values())
    assert len(ROWS) >= 80


@pytest.mark.parametrize("language,kind,source,cell,wanted", ROWS,
                         ids=["%s: %s" % (row[0], row[2]) for row in ROWS])
def test_a_table_row_is_what_the_translator_writes(language, kind, source, cell, wanted):
    assert wanted, "the Trailgrep column needs a code span"
    if kind == "filter":
        result = translate(source, source=language, case_sensitive=True)
        assert result.unsupported == []
        # The first line is the filter; a row may leave an added `where` to its note.
        assert result.query.split("\n")[0] == wanted[0]
        return
    result = translate(_lead(language, source, cell) + source, source=language,
                       case_sensitive=True)
    assert result.unsupported == []
    stages = [line[2:] for line in result.query.split("\n")[1:]]
    assert stages[-len(wanted):] == wanted


def worked_examples():
    """Each `text` fence that is directly followed by a `query` fence, with its
    language: the source and what the page says it becomes."""
    pairs = []
    for h2, h3, body in _sections():
        if h3 != "Worked examples":
            continue
        language = "spl" if h2 == "From SPL" else "scanner"
        fences = []  # (tag, text, first line, last line)
        tag = None
        for number, line in enumerate(body):
            if line.startswith("```"):
                if tag is None:
                    tag, start, block = line[3:].strip(), number, []
                else:
                    fences.append((tag, "\n".join(block), start, number))
                    tag = None
            elif tag is not None:
                block.append(line)
        for (tag, text, _start, end), (next_tag, next_text, next_start, _end) in zip(
                fences, fences[1:]):
            between = [line for line in body[end + 1:next_start] if line.strip()]
            if tag == "text" and next_tag == "query" and not between:
                pairs.append((language, text, next_text))
    return pairs


EXAMPLES = worked_examples()


def test_the_page_has_worked_examples_for_both_languages():
    assert len([pair for pair in EXAMPLES if pair[0] == "spl"]) >= 8
    assert len([pair for pair in EXAMPLES if pair[0] == "scanner"]) >= 8


@pytest.mark.parametrize("language,source,wanted", EXAMPLES,
                         ids=["%s: %s" % (pair[0], pair[1].split("\n")[0][:50])
                              for pair in EXAMPLES])
def test_a_worked_example_is_what_the_translator_writes(language, source, wanted):
    result = translate(source, source=language)
    assert result.query == wanted
    parse(result.query)


def test_the_examples_marked_as_not_translated_are_reported():
    stopped = [(language, source) for language, source, _wanted in EXAMPLES
               if "transaction" in source or "sort -host" in source]
    assert len(stopped) == 2
    for language, source in stopped:
        result = translate(source, source=language)
        assert not result.complete and len(result.unsupported) == 1
        assert any("The query stops before" in line for line in result.warnings)


def test_the_case_section_shows_both_forms():
    default = translate("index=aws eventName=ConsoleLogin", source="spl")
    assert default.query == ('_index=aws eventName:"ConsoleLogin"\n'
                             '| where lower(eventName) == "consolelogin"')
    exact = translate("index=aws eventName=ConsoleLogin", source="spl", case_sensitive=True)
    assert exact.query == '_index=aws eventName="ConsoleLogin"'
    page = "\n".join(_lines())
    assert default.query in page and exact.query in page


def test_the_first_example_is_what_the_command_prints():
    from trailgrep.translate.cli import main
    import io
    out, err = io.StringIO(), io.StringIO()
    status = main(["query", "--from", "spl", "index=web status>=500 earliest=-4h "
                   "| stats count by host | sort - count | head 5"], out, err, io.StringIO())
    page = "\n".join(_lines())
    assert status == 0
    assert "```query\n%s```" % out.getvalue() in page
    assert "```text\n%s```" % err.getvalue() in page


def test_the_rule_example_is_what_the_converter_writes():
    import yaml
    from trailgrep.translate import convert_scanner_rules
    page = "\n".join(_lines())
    blocks = re.findall(r"```yaml\n(.*?)```", page, re.S)
    source = [block for block in blocks if "query_text:" in block]
    shown = [block for block in blocks if block.startswith("id: imported.")]
    assert len(source) == 1 and len(shown) == 1
    result = convert_scanner_rules(source[0], status="staging")
    assert result.refusals == [] and len(result.rules) == 1
    assert result.rules[0].warnings == []
    assert result.rules[0].rule == yaml.safe_load(shown[0])
    assert result.rules[0].to_yaml().endswith(shown[0])
