"""The generated source pages: one per source type, repeatable, and true to the registry.

`trailgrep.sources.docgen` writes `docs/site/ingestion/sources/`. These tests build the
pages again and check them against the registry, the normalizers and the query language,
so a page cannot show a field, a value or a query that the source does not support.
"""

import copy
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

import pytest
import yaml

from trailgrep.core import all_values
from trailgrep.query import compile_predicate, parse, run_stages
from trailgrep.sources import CATEGORIES, SourceType, get_source, list_sources
from trailgrep.sources import _docqueries, _syslog, docgen
from trailgrep.sources._common import ALLOWED_FIELDS, ENTITY_FIELDS, NETWORK_FIELDS, SPEC_FIELDS

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, "src")
DOCS = os.path.join(ROOT, "docs", "site", "ingestion", "sources")
SECTIONS = ("## How logs arrive", "## Set up", "## Sample event", "## Normalized fields",
            "## Example queries")
# Source types that are still being added by other modules while these pages are
# written. Their pages are checked from a fresh generation, not from the docs folder.
MOVING = re.compile(r"^(jamf|lacework|notion|snowflake|sophos|sublime|wiz|entra|m365|gitlab"
                    r"|tailscale|openai):|^google:alerts$")

SOURCES = list_sources()
IDS = [source.id for source in SOURCES]
SETTLED = [source_id for source_id in IDS if not MOVING.match(source_id)]


@pytest.fixture(scope="module")
def pages():
    return docgen.build_pages(DOCS)


def _body(page):
    assert page.startswith("---\n")
    front, body = page[4:].split("\n---\n", 1)
    return yaml.safe_load(front), body


def _blocks(page, language):
    return re.findall(r"^```%s\n(.*?)\n```$" % language, page, flags=re.M | re.S)


def _searchable(source):
    events = []
    for event in _docqueries.stored_events(source):
        event["_all"] = all_values(event)
        events.append(event)
    return events


def _result(text, events):
    query = parse(text)
    matches = compile_predicate(query.filter)
    return run_stages([event for event in copy.deepcopy(events) if matches(event)],
                      query.stages)


# ------------------------------------------------------------------ one page per source

def test_page_names():
    assert docgen.page_name("aws:cloudtrail") == "aws-cloudtrail.md"
    names = [docgen.page_name(source_id) for source_id in IDS]
    assert len(set(names)) == len(names)
    assert docgen.INDEX not in names


def test_every_source_has_a_page(pages):
    assert sorted(pages) == sorted([docgen.INDEX] + [docgen.page_name(i) for i in IDS])
    assert len(pages) == len(IDS) + 1


@pytest.mark.parametrize("source_id", IDS)
def test_page_front_matter_and_sections(pages, source_id):
    source = get_source(source_id)
    meta, body = _body(pages[docgen.page_name(source_id)])
    assert meta["title"] == source.title
    assert source_id in meta["description"] and meta["description"].endswith(".")
    assert meta["order"] == 10 * (CATEGORIES.index(source.category) + 1)
    assert body.lstrip("\n").startswith("# %s\n" % source.title)
    positions = [body.index("\n%s\n" % section) for section in SECTIONS]
    assert positions == sorted(positions)
    assert "`_type` set to `%s`" % source_id in body
    assert source.setup.strip() in body
    assert "](index.md)" in body
    assert not re.search(r"^#{5,}\s", body, flags=re.M)
    assert not any(line != line.rstrip() for line in body.split("\n"))


@pytest.mark.parametrize("source_id", IDS)
def test_page_describes_how_logs_arrive(pages, source_id):
    source = get_source(source_id)
    page = pages[docgen.page_name(source_id)]
    arrive = page.split("## How logs arrive", 1)[1].split("## Set up", 1)[0]
    for kind in source.connection:
        assert "**Connection** `%s`" % kind in arrive
    assert "**Default format** `%s`" % source.default_format in arrive
    assert "**Compression** `%s`" % source.default_compression in arrive
    for path in source.timestamp_paths:
        assert "`%s`" % path in arrive
    assert ("**Envelope**" in arrive) == bool(source.unwrap)
    assert ("**Parsing**" in arrive) == bool(source.parse_line or source.line_parser)
    if "s3" in source.connection and source.key_regex:
        assert source.key_regex in arrive
    assert ("**Default key pattern**" in arrive) == ("s3" in source.connection)


@pytest.mark.parametrize("source_id", IDS)
def test_page_says_whether_a_pulled_type_also_reads_files(pages, source_id):
    """A source type that is pulled from an API: one line says that files of its records
    are read too, or names the source type that the vendor's own files are."""
    from trailgrep.sources import reads_files
    source = get_source(source_id)
    arrive = pages[docgen.page_name(source_id)].split("## How logs arrive", 1)[1].split(
        "## Set up", 1)[0]
    line = [text for text in arrive.splitlines() if "**Files instead of the API**" in text]
    if "s3" in source.connection or "pull" not in source.connection:
        assert line == []
    elif source.files_instead:
        other = get_source(source.files_instead)
        assert len(line) == 1 and "not for this source type" in line[0]
        assert "[`%s`](%s)" % (other.id, docgen.page_name(other.id)) in line[0]
        assert not reads_files(source)
    else:
        assert reads_files(source)
        assert len(line) == 1 and "a bucket connection reads this source type too" in line[0]
        assert "(../open-source-collectors.md)" in line[0]
    index = pages[docgen.INDEX]
    row = [text for text in index.splitlines() if "| `%s` |" % source_id in text][0]
    assert ("files of the same records" in row) == (
        "s3" not in source.connection and reads_files(source))


@pytest.mark.parametrize("source_id", IDS)
def test_page_sample_is_the_first_sample(pages, source_id):
    source = get_source(source_id)
    page = pages[docgen.page_name(source_id)]
    sample = page.split("## Sample event", 1)[1].split("## Normalized fields", 1)[0]
    first = source.samples[0]
    if list(first) == ["message"]:
        assert _blocks(sample, "text") == [first["message"]]
    else:
        shown = _blocks(sample, "json")
        assert shown and yaml.safe_load(shown[0]) == first
    stored = [yaml.safe_load(block) for block in _blocks(sample, "json")][-1:]
    if stored:
        assert "ecs" not in stored[0] and "_type" not in stored[0]


@pytest.mark.parametrize("source_id", IDS)
def test_normalized_fields_table_is_what_the_normalizer_gives(pages, source_id):
    source = get_source(source_id)
    page = pages[docgen.page_name(source_id)]
    table = page.split("## Normalized fields", 1)[1].split("## Example queries", 1)[0]
    listed = re.findall(r"^\| `(ecs\.[^`]+)` \|", table, flags=re.M)
    produced = set()
    for event in _docqueries.stored_events(source):
        for segments, _ in _docqueries.leaves({"ecs": event.get("ecs") or {}}):
            produced.add(".".join(segments))
    assert listed == sorted(produced)
    assert set(name[len("ecs."):] for name in listed) <= ALLOWED_FIELDS
    if not produced:
        assert "adds no `ecs` fields" in table


@pytest.mark.parametrize("source_id", IDS)
def test_three_example_queries_parse_and_return_rows(pages, source_id):
    source = get_source(source_id)
    page = pages[docgen.page_name(source_id)]
    queries = _blocks(page.split("## Example queries", 1)[1], "query")
    assert len(queries) == 3 and len(set(queries)) == 3
    assert _blocks(page, "query") == queries  # no query block anywhere else
    events = _searchable(source)
    for text in queries:
        assert "\n" not in text
        assert text.startswith("_type=%s" % source_id)
        result = _result(text, events)
        if result.rows is not None:
            assert any(all(cell is not None for cell in row) for row in result.rows), text
        else:
            assert result.events, text


def test_a_query_that_names_a_missing_field_is_not_kept():
    source = get_source("aws:cloudtrail")
    events = _searchable(source)
    assert _docqueries._run("_type=aws:cloudtrail | stats count() by eventName", events)
    assert not _docqueries._run("_type=aws:cloudtrail | stats count() by noSuchField", events)
    assert not _docqueries._run("_type=aws:cloudtrail eventName=NoSuchCall", events)
    assert not _docqueries._run("_type=aws:cloudtrail | sort -count()", events)  # no parse
    assert not _docqueries._run("_type=okta:system", events)


# --------------------------------------------------------------------------- the catalog

def test_index_lists_every_source_under_its_category(pages):
    meta, body = _body(pages[docgen.INDEX])
    assert meta["title"] == "Source types" and meta["order"] == 1
    assert "Trailgrep has %d source types" % len(IDS) in body
    headings = re.findall(r"^## (.+)$", body, flags=re.M)
    used = [docgen.CATEGORY_TITLES[c] for c in CATEGORIES
            if any(source.category == c for source in SOURCES)]
    assert headings == used + ["How these pages are made"]
    rows = {}
    section = None
    for line in body.split("\n"):
        if line.startswith("## "):
            section = line[3:]
        match = re.match(r"^\| \[(.+)\]\(([a-z0-9-]+\.md)\) \| `([a-z0-9]+:[a-z0-9]+)` \|", line)
        if match:
            rows[match.group(3)] = (section, match.group(1), match.group(2))
    assert sorted(rows) == IDS
    for source in SOURCES:
        assert rows[source.id] == (docgen.CATEGORY_TITLES[source.category], source.title,
                                   docgen.page_name(source.id))
    assert _blocks(body, "bash") == [docgen.COMMAND]


# ------------------------------------------------------------------------- repeatability

def test_output_is_deterministic(tmp_path, pages):
    assert docgen.build_pages(DOCS) == pages
    first, second = str(tmp_path / "a"), str(tmp_path / "b")
    assert len(docgen.write_pages(first)) == len(IDS) + 1
    assert len(docgen.write_pages(second)) == len(IDS) + 1
    assert sorted(os.listdir(first)) == sorted(os.listdir(second))
    for name in os.listdir(first):
        with open(os.path.join(first, name), "rb") as one, \
                open(os.path.join(second, name), "rb") as two:
            assert one.read() == two.read(), name
    assert docgen.write_pages(first) == []  # nothing changes on a second run
    assert docgen.stale_pages(first) == []


def test_output_does_not_depend_on_hash_order_or_process(tmp_path):
    outputs = []
    for seed in ("1", "2"):
        out = str(tmp_path / ("seed" + seed))
        env = dict(os.environ, PYTHONPATH=SRC, PYTHONHASHSEED=seed)
        done = subprocess.run([sys.executable, "-m", "trailgrep.sources.docgen", "--out", out],
                              cwd=ROOT, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True)
        assert done.returncode == 0, done.stderr
        assert done.stderr == ""
        assert "%d pages in" % (len(IDS) + 1) in done.stdout
        pages = {}
        for name in sorted(os.listdir(out)):
            with open(os.path.join(out, name), "rb") as handle:
                pages[name] = handle.read()
        outputs.append(pages)
    assert outputs[0] == outputs[1]
    assert len(outputs[0]) == len(IDS) + 1


def test_pages_do_not_depend_on_the_clock(monkeypatch):
    # RFC 3164 lines have no year; the page must not change when the year does.
    source = get_source("syslog:rfc3164")
    before = docgen.render_source(source, "x", "")
    real = _syslog.clock
    monkeypatch.setattr(_syslog, "clock", lambda: datetime(2031, 3, 1, tzinfo=timezone.utc))
    assert docgen.render_source(source, "x", "") == before
    assert _syslog.clock() == datetime(2031, 3, 1, tzinfo=timezone.utc)  # put back after use
    monkeypatch.undo()
    assert _syslog.clock is real
    assert "\"timestamp\": \"2026-" in before


def test_generating_pages_leaves_the_samples_alone():
    for source_id in ("aws:cloudtrail", "aws:lambda", "zeek:conn", "azure:signin"):
        source = get_source(source_id)
        before = copy.deepcopy(source.samples)
        docgen.render_source(source)
        assert source.samples == before


# ---------------------------------------------------------------------- the command line

def test_command_line_writes_checks_and_never_deletes(tmp_path, capsys):
    out = str(tmp_path / "pages")
    assert docgen.main(["--out", out]) == 0
    assert "%d written" % (len(IDS) + 1) in capsys.readouterr().out
    assert docgen.main(["--out", out, "--check"]) == 0
    capsys.readouterr()
    page = os.path.join(out, "aws-cloudtrail.md")
    with open(page, "a", encoding="utf-8") as handle:
        handle.write("edited by hand\n")
    stray = os.path.join(out, "left-over.md")
    with open(stray, "w", encoding="utf-8") as handle:
        handle.write("not a source page\n")
    assert docgen.main(["--out", out, "--check"]) == 1
    assert "aws-cloudtrail.md" in capsys.readouterr().out
    assert docgen.stale_pages(out) == ["aws-cloudtrail.md"]
    assert docgen.unknown_pages(out) == ["left-over.md"]
    assert docgen.main(["--out", out]) == 0
    printed = capsys.readouterr().out
    assert "1 written" in printed and "left-over.md" in printed
    assert os.path.exists(stray)
    assert docgen.stale_pages(out) == []


def test_link_to_storage_only_when_the_page_exists(tmp_path):
    source = get_source("aws:cloudtrail")
    link = "](../storage/index.md)"
    out = tmp_path / "ingestion" / "sources"
    assert link not in docgen.render_source(source, "", str(out))
    assert link not in docgen.render_source(source, "", "")
    (tmp_path / "ingestion" / "storage").mkdir(parents=True)
    (tmp_path / "ingestion" / "storage" / "index.md").write_text("x", encoding="utf-8")
    assert link in docgen.render_source(source, "", str(out))  # `out` does not exist yet
    assert link not in docgen.render_source(get_source("okta:system"), "", str(out))


# ------------------------------------------------------------------ the pages in the repo

@pytest.mark.parametrize("source_id", SETTLED)
def test_committed_page_is_current(pages, source_id):
    name = docgen.page_name(source_id)
    path = os.path.join(DOCS, name)
    assert os.path.isfile(path), "no page for %s; run: %s" % (source_id, docgen.COMMAND)
    with open(path, encoding="utf-8", newline="") as handle:
        assert handle.read() == pages[name], "%s is out of date; run: %s" % (name, docgen.COMMAND)


def test_committed_index_lists_the_settled_sources():
    with open(os.path.join(DOCS, docgen.INDEX), encoding="utf-8") as handle:
        text = handle.read()
    for source_id in SETTLED:
        assert "(%s) | `%s` |" % (docgen.page_name(source_id), source_id) in text


# ------------------------------------------------------------------- the query builder

def test_field_and_value_text():
    assert _docqueries.field_text(("a", "b")) == "a.b"
    assert _docqueries.field_text(("packets-lost-no-route",)) == "packets-lost-no-route"
    assert _docqueries.field_text(("winlog", "event_data", "Threat Name")) == \
        "`winlog.event_data.Threat Name`"
    assert _docqueries.field_text(("id.orig_h",)) is None  # a dot inside one key
    assert _docqueries.field_text(()) is None
    assert _docqueries.value_text("ConsoleLogin") == "ConsoleLogin"
    assert _docqueries.value_text(443) == "443"
    assert _docqueries.value_text("Update user") == '"Update user"'
    assert _docqueries.value_text('say "hi" \\ bye') == '"say \\"hi\\" \\\\ bye"'
    for unusable in (True, None, "", [1], {"a": 1}, "x" * 61, "two\nlines", float("nan")):
        assert _docqueries.value_text(unusable) is None


def _made_up(samples, normalize=None):
    return SourceType(id="test:docs", title="Made up", category="custom", connection=("s3",),
                      normalize=normalize, setup="1. Nothing.", samples=tuple(samples))


def test_queries_use_the_source_fields_that_mirror_the_normalized_ones():
    def normalize(event):
        return {"event": {"action": event.get("eventName"), "outcome": event.get("result")},
                "source": {"ip": event.get("clientAddress")}}

    source = _made_up([
        {"eventName": "Login", "clientAddress": "198.51.100.7", "result": "success"},
        {"eventName": "Delete report", "clientAddress": "203.0.113.9", "result": "failure"},
    ], normalize)
    examples = _docqueries.example_queries(source)
    assert [text for _, text in examples] == [
        "_type=test:docs eventName=Login | stats count() by clientAddress",
        "_type=test:docs ecs.event.outcome=failure | stats count() by ecs.source.ip"
        " | sort -count",
        "_type=test:docs ecs.source.ip=203.0.113.9 | stats count() by ecs.event.action",
    ]
    assert examples[0][0] == "Count `Login` events by `clientAddress`."


def test_queries_for_a_source_without_normalized_fields():
    source = _made_up([{"message": "sshd accepted a login for alice"}])
    texts = [text for _, text in _docqueries.example_queries(source)]
    assert texts == ["_type=test:docs accepted", "_type=test:docs login",
                     "_type=test:docs | limit 10"]
    assert _docqueries.example_queries(_made_up([])) == []
    page = docgen.render_source(_made_up([]))
    assert "has no sample event" in page and "No example query" in page
