"""`matched` behind a `head`: the number of events that match, or no number at all.

A read stops at as many events as the stages can use. For `msg=*ell* | head 5`, a
filter that is checked row by row, that is five: the executor reads until five events
match and stops. `meta.matched` was then 5 with `more` false, for a filter that matches
3,000 events, and everything that reads `matched` took it for the total.

What holds: a number in `matched` without `more` is the number of events that match.
When a `head` stopped the read with hits left unchecked, `matched` is None and
`at_least` holds how many had matched by then. The result is whole: `more` stays false.
Where the engine counts the filter itself, its count is `matched`, behind `head` too.

Every case runs on the in-memory engine, on the chunk engine and through the Quickwit
client. No Quickwit node runs here: the client's requests are answered in this process
(`Answered`), so what is checked for it is the client and the executor above it, not
the node. `test_query_engine_live.py` is the place where a node answers.
"""

import importlib

import pytest

from trailgrep.engine import QuickwitEngine, engine_index_id, index_config
from trailgrep.engine.chunk import native
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.query import QueryError, parse
from trailgrep.store import timestamp

execute = importlib.import_module("trailgrep.query.execute").execute

NOW = 1797854400         # 2026-12-21T12:00:00Z
START = NOW - 7200
EVENTS = 3000
ENGINES = ["fake", "chunk", "quickwit-client"]
#: The kinds of value of a field as the search API of Quickwit names them.
ENGINE_TYPES = {"text": "keyword", "int": "long", "float": "double", "bool": "boolean",
                "date": "date"}
#: Checked row by row: more distinct values than a filter is expanded into.
ROW_CHECKED = "_index=msgs msg=*ell*"
#: Answered by the engine alone.
COUNTED = "_index=msgs _type=t"


def events(count=EVENTS):
    return [{"_time": timestamp(NOW - 1 - number)[:19] + "Z", "_id": "e%05d" % number,
             "_type": "t", "msg": "hello world %d" % number, "n": number,
             "half": number % 2} for number in range(count)]


class Answered(QuickwitEngine):
    """The Quickwit client with every request answered here: a search by the in-memory
    engine over the same events, in the shape both share; the rest as an index of the
    full profile answers for itself. A request that is not expected fails the test."""

    def __init__(self, held, name):
        QuickwitEngine.__init__(self, "http://engine.invalid:7280")
        self.held, self.index = held, name

    def _request(self, method, path, body=None, content_type="application/json"):
        index_id = engine_index_id(self.index)
        said = {"index_config": index_config(self.index)}
        if (method, path) == ("GET", "/indexes"):
            return [said]
        if (method, path) == ("GET", "/indexes/" + index_id):
            return said
        if method == "GET" and path.split("?")[0] == "/_elastic/%s/_field_caps" % index_id:
            return {"indices": [index_id], "fields": {
                field: {ENGINE_TYPES[kind]: {"type": ENGINE_TYPES[kind]} for kind in kinds}
                for field, kinds in self.held.field_types([self.index]).items()}}
        if (method, path) == ("POST", "/_elastic/%s/_search" % index_id):
            return self.held.search([self.index], body)   # the time range is in the body
        raise AssertionError("a request nobody answers: %s %s" % (method, path))


def build(kind, folder, count=EVENTS, name="msgs"):
    if kind in ("fake", "quickwit-client"):
        engine = FakeEngine()
        engine.add(name, events(count))
        return engine if kind == "fake" else Answered(engine, name)
    engine = ChunkEngine(str(folder / "chunks"), scan_workers=0)
    engine.create_index(name)
    rows = events(count)
    for offset in range(0, len(rows), 1000):
        part = rows[offset:offset + 1000]
        assert engine.ingest(name, part) == {"ingested": len(part), "rejected": 0}
    return engine


@pytest.fixture(scope="module", params=ENGINES)
def engine(request, tmp_path_factory):
    patch = pytest.MonkeyPatch()
    patch.setenv(native.MODE_VARIABLE, "off")   # the reader every machine has
    made = build(request.param, tmp_path_factory.mktemp("head-" + request.param))
    yield made
    patch.undo()


def run(engine, text, limit=100, **options):
    return execute(parse(text), engine, START, NOW, limit=limit, **options)


def count_of(result):
    meta = result.meta
    assert "count_stopped" not in meta, "the executor's own mark is not for callers"
    return meta["matched"], meta.get("at_least"), meta["more"], meta["exact"], meta["partial"]


# ------------------------------------------------- a head stopped the read: no count


STOPPED = [
    ("| head 5", 100, 5),
    ("| head 50", 50, 50),                        # `head N` under a limit of N
    ("| limit 5", 100, 5),
    ("| head 1", 100, 1),
    ("| eval x = 1 | head 5", 100, 5),
    ("| eval x = 1 | eval y = 2 | head 5", 100, 5),
    ("| fields msg, n | head 5", 100, 5),
    ("| fields - half | head 5", 100, 5),
    ("| rename msg as text | head 5", 100, 5),
    ("| rex field=msg \"world (?<w>[0-9]+)\" | head 5", 100, 5),
    ("| head 5 | stats count()", 100, 5),
    ("| head 5 | stats count() by half", 100, 5),
    ("| head 5 | where n >= 0", 100, 5),
    ("| head 5 | sort -n", 100, 5),
    ("| head 5 | dedup half", 100, 5),
    ("| head 5 | tail 2", 100, 5),
    ("| head 5 | top half", 100, 5),
    ("| head 5 | rare half", 100, 5),
    ("| head 5 | timechart span=1h count()", 100, 5),
    ("| head 7 | head 2", 100, 7),                # the first `head` is where the read stops
    ("| head 5 | fields msg", 100, 5),
]


@pytest.mark.parametrize("stages, limit, found", STOPPED, ids=[case[0] for case in STOPPED])
def test_a_head_that_stopped_the_read_gives_no_count(engine, stages, limit, found):
    result = run(engine, "%s %s" % (ROW_CHECKED, stages), limit)
    assert count_of(result) == (None, found, False, False, False), (
        "3,000 events match %r; %r" % (ROW_CHECKED, result.meta))


def test_the_rows_of_such_a_result_are_whole(engine):
    """Nothing about the result changes: five events, the newest, and no `more`."""
    result = run(engine, ROW_CHECKED + " | head 5")
    assert [event["n"] for event in result.events] == [0, 1, 2, 3, 4]
    table = run(engine, ROW_CHECKED + " | head 5 | stats count() as events")
    assert table.rows == [[5]] and table.meta["more"] is False


def test_head_zero_reads_nothing_and_counts_nothing(engine):
    result = run(engine, ROW_CHECKED + " | head 0")
    assert result.events == []
    assert count_of(result) == (None, 0, False, False, False)


def test_a_head_inside_a_join_s_left_side(engine):
    """A left join gives a row for each row: the `head` behind it stops the read."""
    text = "%s | join {{ _index=msgs _type=t n=0 | fields n, half }} on n | head 5" % ROW_CHECKED
    result = run(engine, text)
    assert count_of(result) == (None, 5, False, False, False)


# ------------------------------------------------------ the limit cut it: as before


def test_a_head_above_the_limit_is_cut_by_the_limit_and_says_more(engine):
    result = run(engine, ROW_CHECKED + " | head 500", 50)
    assert len(result.events) == 50
    assert count_of(result) == (50, None, True, False, False)
    assert "at_least" not in result.meta


def test_no_head_and_a_limit_is_as_it_was(engine):
    """`matched` with `more` is the events found so far: that reading is unchanged."""
    result = run(engine, ROW_CHECKED, 5)
    assert count_of(result) == (5, None, True, False, False)
    staged = run(engine, ROW_CHECKED + " | eval x = 1", 5)
    assert staged.meta["more"] is True and staged.meta["matched"] == 6
    assert "at_least" not in result.meta and "at_least" not in staged.meta


def test_a_read_the_scan_limit_stopped_is_partial_as_it_was(engine):
    result = run(engine, ROW_CHECKED + " | sort n | head 5", max_scan=100)
    assert count_of(result) == (100, None, True, False, True)
    stopped = run(engine, ROW_CHECKED + " | head 500", 1000, max_scan=100)
    assert count_of(stopped) == (100, None, True, False, True)


# -------------------------------------------------------------------------- controls


READ_TO_THE_END = [
    "| sort n | head 5",                          # a sort reads every event before it cuts
    "| sort -n | head 5 | stats count()",
    "| where n >= 0 | head 5",                    # `where` may drop rows before the `head`
    "| dedup half | head 5",
    "| stats count() by half | head 1",
    "| top 5 half",
    "| rare 5 half",
    "| tail 5",
    "| timechart span=1h count() | head 1",
    "| join type=inner {{ _index=msgs _type=t | fields n, half }} on n | head 5",
]


@pytest.mark.parametrize("stages", READ_TO_THE_END)
def test_a_query_that_reads_every_event_counts_them(engine, stages):
    result = run(engine, "%s %s" % (ROW_CHECKED, stages))
    assert count_of(result) == (EVENTS, None, False, False, False), result.meta
    assert "at_least" not in result.meta


@pytest.mark.parametrize("stages", ["| head 5", "| eval x = 1 | head 5", "| head 5 | stats count()",
                                    "| head 50", "| head 0"])
def test_the_engine_s_own_count_stays_behind_head(engine, stages):
    """The engine answers this filter itself and counts its hits: 3,000, whatever the
    `head` let through."""
    result = run(engine, "%s %s" % (COUNTED, stages), 50)
    assert count_of(result) == (EVENTS, None, False, True, False), result.meta
    assert "at_least" not in result.meta


def test_a_filter_without_stages_never_loses_its_number(engine):
    for text, limit in ((ROW_CHECKED, 5), (ROW_CHECKED, 10000), (COUNTED, 5), (COUNTED, 0)):
        meta = run(engine, text, limit).meta
        assert isinstance(meta["matched"], int) and "at_least" not in meta, (text, limit, meta)
    assert run(engine, ROW_CHECKED, 10000).meta["matched"] == EVENTS


@pytest.mark.parametrize("kind", ENGINES)
def test_a_head_that_took_the_last_hit_left_nothing_unread(kind, tmp_path, monkeypatch):
    """1,200 events and `head 1200`: the read stopped at the last hit the engine had
    counted. Nothing was left unchecked, so 1,200 is the total. So it is for a `head`
    that no read can fill."""
    monkeypatch.setenv(native.MODE_VARIABLE, "off")
    engine = build(kind, tmp_path, 1200)
    last = run(engine, ROW_CHECKED + " | head 1200", 2000)
    assert count_of(last) == (1200, None, False, False, False)
    beyond = run(engine, ROW_CHECKED + " | head 2000", 2000)
    assert count_of(beyond) == (1200, None, False, False, False)
    short = run(engine, ROW_CHECKED + " | head 1199", 2000)
    assert count_of(short) == (None, 1199, False, False, False)


# ----------------------------------------------------- subqueries and let bindings


def test_a_head_inside_a_subquery_is_the_subquery_s_business(engine):
    """The inner `head 5` stops the inner read. The main query reads every event its
    own filter leaves, and counts them: five."""
    text = "%s n in {{ %s | head 5 | fields n }}" % (ROW_CHECKED, ROW_CHECKED)
    result = run(engine, text)
    assert [event["n"] for event in result.events] == [0, 1, 2, 3, 4]
    assert count_of(result)[:3] == (5, None, False) and "at_least" not in result.meta


def test_a_head_inside_a_let_binding(engine):
    text = ("let newest = {{ %s | head 5 | fields n }}; %s n in $newest "
            "| stats count() as events" % (ROW_CHECKED, ROW_CHECKED))
    result = run(engine, text)
    assert result.rows == [[5]]
    assert count_of(result)[:3] == (5, None, False) and "at_least" not in result.meta


def test_a_head_in_the_main_query_behind_a_subquery_filter(engine):
    """The set holds 50 events; the main `head 5` stops at five of them."""
    text = "%s n in {{ %s | head 50 | fields n }} | head 5" % (ROW_CHECKED, ROW_CHECKED)
    result = run(engine, text)
    assert len(result.events) == 5
    assert count_of(result) == (None, 5, False, False, False)


def test_toscalar_of_a_subquery_with_a_head(engine):
    text = "%s | sort n | head 3 | eval first = toscalar({{ %s | head 1 | fields n }})" % (
        ROW_CHECKED, ROW_CHECKED)
    result = run(engine, text)
    assert [event["first"] for event in result.events] == [0, 0, 0]
    assert count_of(result)[:3] == (EVENTS, None, False)


# --------------------------------------------- an engine that gives no count of its own


class Uncounted(FakeEngine):
    """An engine that gives a lower bound for its count of hits, not the count."""

    def search(self, *args, **kwargs):
        response = super().search(*args, **kwargs)
        total = (response.get("hits") or {}).get("total")
        if isinstance(total, dict):
            total["relation"] = "gte"
        return response


def test_without_the_engine_s_count_a_head_gives_no_count_for_any_filter():
    """The filter is one the engine answers, but it did not count its hits: behind
    `head 5` nobody knows how many there are."""
    engine = Uncounted()
    engine.add("msgs", events(200))
    result = run(engine, COUNTED + " | head 5")
    assert count_of(result)[:3] == (None, 5, False), result.meta
    whole = run(engine, COUNTED + " | sort n | head 5")
    assert count_of(whole)[:3] == (200, None, False)


def test_a_cursor_read_is_untouched(engine):
    """`after` goes on behind a cursor, for a query without stages only."""
    first = run(engine, ROW_CHECKED, 5)
    assert first.cursor is not None
    again = run(engine, ROW_CHECKED, 5, after=first.cursor)
    assert again.meta["matched"] == 5 and again.meta["more"] is True
    assert "at_least" not in again.meta
    with pytest.raises(QueryError):
        run(engine, ROW_CHECKED + " | head 5", 5, after=first.cursor)
