"""The executor: event queries, paging, limits, pushdown, scans, subqueries, sets, joins,
the access-control restriction and the differential check against the predicate."""

import importlib

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine import fake as fake_module
from trailgrep.engine.fake import FakeEngine, stored_event
from trailgrep.query import QueryError, ast, pushdown

execute_module = importlib.import_module("trailgrep.query.execute")

compile_predicate = pytest.importorskip("trailgrep.query.predicate").compile_predicate
rows_in_memory = pytest.importorskip("trailgrep.query.stages").run_stages
execute = execute_module.execute


def run_stages(records, stages, *more):
    """`run_stages`, with every time spelled as `execute` returns it (the engine's way)."""
    table = rows_in_memory(records, stages, *more)
    if table.rows is not None:
        table.rows = execute_module._as_engine_time(table.rows)
    if table.events is not None:
        table.events = execute_module._as_engine_time(table.events)
    return table
resolve_time_bound = execute_module.resolve_time_bound

from test_query_enginefilter import make_corpus, random_filters  # noqa: E402

T, V, Q = ast.Term, ast.Value, ast.Query
META_KEYS = {"exact", "pushdown", "approximate", "partial", "matched", "scanned", "engine_ms",
             "total_ms", "notes", "more", "engine_queries", "indexes"}
#: A filter the engine cannot answer exactly, whatever the fields hold: a field glob.
INEXACT = T("userIdentity.*", ":", V("alice"))


def count(alias="count"):
    return ast.Agg("count", None, None, alias)


def newest_first(events):
    """Newest first, and as the engine hands events back: `_time` and any timestamp string
    in UTC without trailing fraction zeros (`stored_event`)."""
    ordered = sorted(events, key=lambda event: fake_module._nanos(event["_time"]), reverse=True)
    return [stored_event(event) for event in ordered]


def ids(result):
    return [event["_id"] for event in result.events]


@pytest.fixture(scope="module")
def corpus():
    events = make_corpus(1200)
    engine = FakeEngine()
    engine.add("main", events)
    return engine, newest_first(events)


def expected(events, node):
    predicate = compile_predicate(node)
    return [event for event in events if predicate(event)]


# --------------------------------------------------------------------------- event queries


def test_event_query_newest_first_with_limit_and_meta(corpus):
    engine, events = corpus
    node = T("eventName", ":", V("getobject"))
    want = expected(events, node)
    result = execute(Q(node), engine, None, None, limit=7)
    assert result.columns is None and result.rows is None
    assert sorted(ids(result)) == sorted(event["_id"] for event in want[:7])
    assert [event["_time"] for event in result.events] == [event["_time"] for event in want[:7]]
    assert set(result.meta) == META_KEYS
    assert result.meta["exact"] is True and result.meta["pushdown"] is False
    assert result.meta["partial"] is False and result.meta["approximate"] is False
    assert result.meta["matched"] == len(want)  # the engine's total for an exact filter
    assert isinstance(result.meta["engine_ms"], int) and isinstance(result.meta["total_ms"], int)
    assert "_all" not in result.events[0]
    assert execute(Q(node), engine, None, None, limit=0).events == []
    assert ids(execute(Q(ast.MatchAll()), engine, None, None, limit=3)) == [e["_id"] for e in events[:3]] \
        or len(set(e["_time"] for e in events[:4])) < 4


def test_inexact_filters_are_verified_with_the_predicate(corpus):
    engine, events = corpus
    node = INEXACT
    result = execute(Q(node), engine, None, None, limit=10000)
    assert sorted(ids(result)) == sorted(event["_id"] for event in expected(events, node))
    assert result.meta["exact"] is False and result.meta["notes"]
    assert result.meta["scanned"] > result.meta["matched"] == len(result.events)
    assert result.meta["more"] is False  # every hit was read, so `matched` is the total


def test_time_range_is_passed_to_the_engine(corpus):
    engine, events = corpus
    start, end = 1797761100, 1797761400  # 10:05:00 to 10:10:00
    result = execute(Q(ast.MatchAll()), engine, start, end, limit=10000)
    want = [e for e in events if "2026-12-20T10:05:00" <= e["_time"] < "2026-12-20T10:10:00"]
    assert sorted(ids(result)) == sorted(e["_id"] for e in want) and want
    assert engine.calls[-1][2:] == (start, end)


TIE_BREAK_SORT = [{"_time": {"order": "desc"}}, {"_shard_doc": {"order": "desc"}}]


class OneSortKey(object):
    """An engine without a tie-breaker: it sorts on `_time` only and returns one sort value,
    so `search_after` skips the rest of the events that share the last timestamp."""

    def __init__(self, engine, inclusive=False):
        self.engine, self.inclusive = engine, inclusive

    def list_indexes(self):
        return self.engine.list_indexes()

    def search(self, indexes, body, start=None, end=None):
        if "sort" in body:
            body = dict(body, sort=body["sort"][:1])
        if "search_after" in body:
            # `inclusive`: resume at the sort value instead of after it.
            body = dict(body, search_after=[body["search_after"][0] + (1 if self.inclusive else 0)])
        return self.engine.search(indexes, body, start, end)


def test_paging_resumes_after_the_last_hit_with_a_tie_breaker(corpus, monkeypatch):
    engine, events = corpus
    assert len(set(event["_time"] for event in events)) < len(events)  # the corpus has ties
    monkeypatch.setattr(execute_module, "MIN_PAGE", 7)
    monkeypatch.setattr(execute_module, "MAX_PAGE", 7)
    before = len(engine.calls)
    result = execute(Q(ast.MatchAll()), engine, None, None, limit=100000)
    got = ids(result)
    assert len(got) == len(set(got)) == len(events)
    assert [event["_time"] for event in result.events] == [event["_time"] for event in events]
    pages = engine.calls[before:]
    assert len(events) // 7 <= len(pages) <= len(events) // 7 + 2      # no page is cut back
    assert all(body["sort"] == TIE_BREAK_SORT and body["size"] <= 7 for _, body, _, _ in pages)
    assert "search_after" not in pages[0][1]
    assert all(len(body["search_after"]) == 2 for _, body, _, _ in pages[1:])
    assert result.meta["scanned"] == len(events) and result.meta["partial"] is False
    assert not result.meta["notes"]


def test_paging_over_two_indexes_and_one_timestamp(monkeypatch):
    engine = FakeEngine()
    same = [{"_id": "s%d" % n, "_time": "2026-12-20T10:00:00.000Z", "n": n} for n in range(12)]
    older = [{"_id": "o%d" % n, "_time": "2026-12-20T09:00:%02d.000Z" % n, "n": n} for n in range(6)]
    engine.add("one", same[:7] + older[:2])
    engine.add("two", same[7:] + older[2:])
    monkeypatch.setattr(execute_module, "MIN_PAGE", 5)
    monkeypatch.setattr(execute_module, "MAX_PAGE", 5)
    result = execute(Q(ast.MatchAll()), engine, None, None, limit=100)
    assert len(ids(result)) == 18 and len(set(ids(result))) == 18 and not result.meta["notes"]
    assert result.meta["scanned"] == 18 and len(engine.calls) == 4
    few = execute(Q(T("n", ">=", V("3"))), engine, None, None, limit=4)
    assert len(ids(few)) == 4 and few.meta["matched"] == 12


def test_paging_without_a_tie_breaker_cuts_pages_at_a_change_of_timestamp(corpus, monkeypatch):
    """The older path, kept for an engine that returns one sort value."""
    engine, events = corpus
    monkeypatch.setattr(execute_module, "MIN_PAGE", 9)
    monkeypatch.setattr(execute_module, "MAX_PAGE", 9)
    node = T("userAgent", ":", V("aws"))
    want = [event["_id"] for event in expected(events, node)]
    for inclusive in (False, True):
        result = execute(Q(node), OneSortKey(engine, inclusive), None, None, limit=100000)
        assert sorted(ids(result)) == sorted(want) and len(ids(result)) == len(set(ids(result)))
    everything = execute(Q(ast.MatchAll()), OneSortKey(engine), None, None, limit=100000)
    assert len(ids(everything)) == len(set(ids(everything))) == len(events)


def test_more_events_on_one_timestamp_than_a_page_holds(monkeypatch):
    engine = FakeEngine()
    same = [{"_id": "s%d" % n, "_time": "2026-12-20T10:00:00.000Z", "n": n} for n in range(12)]
    older = [{"_id": "o%d" % n, "_time": "2026-12-20T09:00:%02d.000Z" % n, "n": n} for n in range(5)]
    engine.add("main", same + older)
    monkeypatch.setattr(execute_module, "MIN_PAGE", 2)
    monkeypatch.setattr(execute_module, "MAX_PAGE", 5)
    result = execute(Q(ast.MatchAll()), engine, None, None, limit=100)   # the tie-breaker pages through
    assert len(result.events) == 17 and len(set(ids(result))) == 17 and not result.meta["notes"]
    # Without a tie-breaker the page grows to hold the group, and says so when it cannot.
    monkeypatch.setattr(execute_module, "MAX_PAGE", 20)
    result = execute(Q(ast.MatchAll()), OneSortKey(engine), None, None, limit=100)
    assert len(result.events) == 17 and len(set(ids(result))) == 17 and not result.meta["notes"]
    monkeypatch.setattr(execute_module, "MAX_PAGE", 5)
    result = execute(Q(ast.MatchAll()), OneSortKey(engine), None, None, limit=100)
    assert len(set(ids(result))) == len(ids(result))
    assert any("share one timestamp" in note for note in result.meta["notes"])
    assert set(ids(result)) >= set(event["_id"] for event in older)


_EVAL = ast.Eval("twice", ast.Binary("*", ast.Col("bytes"), ast.Lit(2)))
_KEEP = ast.Fields(("eventName", "status"))
_DROP = ast.Fields(("status",), True)
_RENAME = ast.Rename((("eventName", "what"),))
_REX = ast.Rex("eventName", "(?P<verb>^[A-Z][a-z]+)")
_WHERE = ast.Where(ast.Binary(">", ast.Col("bytes"), ast.Lit(1000)))
_LOOKUP = ast.Lookup("names", "eventName", None, ("kind",))
_NAMES = {"names": [{"eventName": "GetObject", "kind": "read"},
                    {"eventName": "PutObject", "kind": "write"}]}


@pytest.mark.parametrize("stages, reads", [
    ((ast.Head(2), _KEEP), 2),
    ((_KEEP, ast.Head(2)), 2),
    ((_EVAL, _RENAME, _REX, _DROP, ast.Head(5), _KEEP), 5),
    ((_LOOKUP, ast.Head(4)), 4),
    ((ast.Join("left", ast.LookupTable("names"), "eventName", "eventName"), ast.Head(3)), 3),
    ((ast.Head(6), _WHERE, ast.Stats((count(),), ("status",))), 6),
    ((ast.Head(3), ast.Tail(1)), 3),
    ((ast.Head(0), _KEEP), 0),
    # Events that stay events: as many as are shown, and one that says there are more.
    ((_EVAL,), 8),
    ((_RENAME, _DROP, _REX, _LOOKUP), 8),
    # Every event is needed: a stage drops or orders rows before the `head`, or the
    # stages give a table, and a table is returned whole.
    ((_WHERE, ast.Head(2)), None),
    ((ast.Dedup(("eventName",)), ast.Head(2)), None),
    ((ast.Sort((ast.SortKey("bytes", True),)), ast.Head(2)), None),
    ((ast.Tail(2), ast.Head(1)), None),
    ((ast.Join("inner", ast.LookupTable("names"), "eventName", "eventName"), ast.Head(2)),
     None),
    ((_KEEP,), None),
    ((_EVAL, _KEEP), None),
])
def test_reading_stops_where_the_stages_stop_looking(corpus, stages, reads):
    """`... | head 2 | fields a, b` read every matching event, 66,796 of them in 5 s on
    the public CloudTrail copy, to show two. What it shows is what the stages give on
    every event."""
    engine, events = corpus
    node = T("eventName", ":", V("*object"))
    every = execute(Q(node), engine, None, None, limit=10 ** 6).events
    assert len(every) > 100
    want = run_stages([dict(event) for event in every], stages, _NAMES)
    result = execute(Q(node, stages), engine, None, None, limit=7, lookups=_NAMES)
    assert (result.columns, result.rows) == (want.columns, want.rows)
    if want.events is None:
        assert result.events is None and result.meta["more"] is False
    else:
        assert result.events == want.events[:7]
        assert result.meta["more"] is (len(want.events) > 7)
    assert result.meta["scanned"] == (len(every) if reads is None else reads)
    assert result.meta["matched"] == len(every), "the engine's count, whatever was read"
    assert result.meta["partial"] is False and result.meta["notes"] == []
    assert execute_module._events_needed(stages, 7) == reads


def test_reading_stops_early_for_a_filter_that_is_checked_row_by_row(corpus):
    engine, events = corpus
    every = execute(Q(INEXACT), engine, None, None, limit=10 ** 6)
    assert every.meta["exact"] is False and len(every.events) > 6
    stages = (_EVAL, ast.Head(3), _KEEP)
    want = run_stages([dict(event) for event in every.events], stages)
    result = execute(Q(INEXACT, stages), engine, None, None, limit=100)
    assert (result.columns, result.rows) == (want.columns, want.rows)
    assert len(result.rows) == 3 and result.meta["scanned"] < every.meta["scanned"]


def test_head_alone_is_an_event_query(corpus):
    engine, events = corpus
    result = execute(Q(ast.MatchAll(), (ast.Head(3),)), engine, None, None, limit=100)
    assert len(result.events) == 3 and result.meta["scanned"] == 3
    assert [e["_time"] for e in result.events] == [e["_time"] for e in events[:3]]
    assert len(execute(Q(ast.MatchAll(), (ast.Head(50),)), engine, None, None, limit=4).events) == 4


def test_max_scan_stops_an_event_query_and_sets_partial(corpus):
    engine, events = corpus
    node = INEXACT  # hits are verified
    result = execute(Q(node), engine, None, None, limit=10000, max_scan=60)
    assert result.meta["partial"] is True and result.meta["scanned"] == 60
    assert result.meta["more"] is True
    assert result.meta["matched"] == len(result.events) < len(expected(events, node))
    full = execute(Q(node), engine, None, None, limit=10000, max_scan=200000)
    assert full.meta["partial"] is False
    assert ids(result) == ids(full)[:len(result.events)]
    # Reaching `limit` is not a partial result.
    assert execute(Q(node), engine, None, None, limit=2, max_scan=10000).meta["partial"] is False


def test_max_scan_stops_a_scan_and_sets_partial(corpus):
    engine, events = corpus
    stages = (ast.Stats((ast.Agg("mode", "eventName", None, "names"),)),)  # not pushed down
    result = execute(Q(ast.MatchAll(), stages), engine, None, None, max_scan=100)
    assert result.meta["partial"] is True and result.meta["scanned"] == 100
    assert result.meta["pushdown"] is False
    assert result.meta["matched"] == len(events)  # the engine's count, not the events read
    assert result.rows == run_stages(events[:100], stages).rows or len(result.rows) == 1
    # A table from a read that stopped early is never passed off as whole.
    assert result.meta["exact"] is False and result.meta["more"] is True
    assert result.meta["notes"] == [
        "Read the newest 100 of 1,200 matching events (the scan limit is 100); the result covers "
        "those only. Narrow the time range or the filter."]


# --------------------------------------------------------------------------- pushdown and scan


def test_pushdown_is_used_for_an_exact_filter(corpus):
    engine, events = corpus
    node = T("eventName", ":", V("getobject"))
    stages = (ast.Stats((count("n"), ast.Agg("sum", "bytes", None, "total")), ("userIdentity.userName",)),
              ast.Where(ast.Binary(">", ast.Col("n"), ast.Lit(2))),
              ast.Eval("double", ast.Binary("*", ast.Col("n"), ast.Lit(2))),
              ast.Sort((ast.SortKey("n", True), ast.SortKey("userIdentity.userName"))),
              ast.Head(4))
    before = len(engine.calls)
    result = execute(Q(node, stages), engine, None, None)
    want = run_stages(expected(events, node), stages)
    assert (result.columns, result.rows) == (want.columns, want.rows) and result.rows
    assert result.events is None
    assert result.meta["pushdown"] is True and result.meta["scanned"] == 0
    assert result.meta["matched"] == len(expected(events, node))
    sent = [body for _, body, _, _ in engine.calls[before:]]
    assert sent[-1]["size"] == 0 and "aggs" in sent[-1] and sent[-1]["track_total_hits"] is True


def test_pushdown_result_can_end_as_events_or_table(corpus):
    engine, events = corpus
    stages = (ast.Timechart(600, (count(),), "_type"), ast.Fields(("_time", "count")))
    result = execute(Q(ast.MatchAll(), stages), engine, None, None)
    want = run_stages(events, stages)
    assert (result.columns, result.rows) == (want.columns, want.rows)
    assert result.meta["pushdown"] is True
    top = execute(Q(ast.MatchAll(), (ast.Top(3, ("eventName",)),)), engine, None, None)
    assert top.rows == run_stages(events, (ast.Top(3, ("eventName",)),)).rows


def test_estimates_set_approximate(corpus):
    engine, events = corpus
    stages = (ast.Stats((ast.Agg("dc", "sourceIPAddress", None, "ips"),)),)
    result = execute(Q(ast.MatchAll(), stages), engine, None, None)
    assert result.meta["pushdown"] is True and result.meta["approximate"] is True
    assert result.rows == run_stages(events, stages).rows  # exact in the fake engine


def test_inexact_filter_scans_instead_of_pushing_down(corpus):
    engine, events = corpus
    node = INEXACT
    stages = (ast.Stats((count(),), ("eventName",)),)
    result = execute(Q(node, stages), engine, None, None)
    want = run_stages(expected(events, node), stages)
    assert (result.columns, result.rows) == (want.columns, want.rows)
    assert result.meta["pushdown"] is False and result.meta["exact"] is False
    assert result.meta["matched"] == len(expected(events, node)) < result.meta["scanned"]


def test_text_in_an_aggregated_field_falls_back_to_a_scan(corpus):
    engine, events = corpus
    stages = (ast.Stats((ast.Agg("sum", "mixed", None, "total"), count()),),)
    result = execute(Q(ast.MatchAll(), stages), engine, None, None)
    assert result.rows == run_stages(events, stages).rows
    assert result.meta["pushdown"] is False
    assert any("text values" in note for note in result.meta["notes"])
    # Where the filter leaves only numbers, the same stage is pushed down.
    node = T("mixed", "=", V("7", quoted=True))
    numbers_only = ast.And((node, ast.Not(T("mixed", ":", V("*7*")))))
    result = execute(Q(ast.Exists("bytes"), (ast.Stats((ast.Agg("sum", "bytes", None, "t"),)),)),
                     engine, None, None)
    assert result.meta["pushdown"] is True
    assert result.rows == [[sum(event["bytes"] for event in events)]]
    assert numbers_only is not None


def test_rare_and_engine_errors_fall_back_to_a_scan(corpus, monkeypatch):
    engine, events = corpus
    stage = ast.Top(2, ("userIdentity.userName",), rare=True)
    assert execute(Q(ast.MatchAll(), (stage,)), engine, None, None).meta["pushdown"] is True
    monkeypatch.setattr(pushdown, "GROUP_SIZE", 3)
    result = execute(Q(ast.MatchAll(), (stage,)), engine, None, None)
    assert result.rows == run_stages(events, (stage,)).rows
    assert result.meta["pushdown"] is False and any("cut off" in n for n in result.meta["notes"])
    # A cut-off `stats by` has lost groups: it is aggregated in memory when the events fit.
    by_name = (ast.Stats((count(),), ("eventName",)),)
    grouped = execute(Q(ast.MatchAll(), by_name), engine, None, None)
    assert grouped.meta["pushdown"] is False and grouped.rows == run_stages(events, by_name).rows
    assert grouped.meta["partial"] is False and grouped.meta["exact"] is True
    assert "more than 3 groups; aggregated in memory" in grouped.meta["notes"]
    # With more events than may be read, the cut list is returned and says what it is.
    cut = execute(Q(ast.MatchAll(), by_name), engine, None, None, max_scan=50)
    assert cut.meta["pushdown"] is True and cut.meta["approximate"] is True and len(cut.rows) == 3
    assert cut.meta["partial"] is True and cut.meta["exact"] is False and cut.meta["more"] is True
    assert cut.meta["matched"] == len(events)
    assert cut.meta["notes"] == ["A list of groups was cut at 3, the largest by count; the other groups "
                                 "are missing. Narrow the time range or the filter."]
    monkeypatch.undo()
    # The engine refuses the aggregation (too many buckets): scan instead.
    monkeypatch.setattr(fake_module, "MAX_BUCKETS", 4)
    stages = (ast.Stats((count(),), ("eventName",)),)
    result = execute(Q(ast.MatchAll(), stages), engine, None, None)
    assert result.rows == run_stages(events, stages).rows
    assert result.meta["pushdown"] is False
    assert any("could not aggregate" in note for note in result.meta["notes"])


def test_an_unreachable_engine_is_not_hidden(corpus):
    class Down(object):
        def list_indexes(self):
            return ["main"]

        def search(self, indexes, body, start=None, end=None):
            raise EngineError("cannot reach the engine")

    with pytest.raises(EngineError):
        execute(Q(ast.MatchAll(), (ast.Stats((count(),)),)), Down(), None, None)


def test_scan_runs_every_stage_in_memory(corpus):
    engine, events = corpus
    stages = (ast.Where(ast.Binary(">", ast.Col("bytes"), ast.Lit(1000))),
              ast.Sort((ast.SortKey("bytes", True), ast.SortKey("_id"))))
    result = execute(Q(ast.Exists("status"), stages), engine, None, None, limit=5)
    want = run_stages(expected(events, ast.Exists("status")), stages)
    assert ids(result) == [event["_id"] for event in want.events[:5]]
    assert result.meta["scanned"] == result.meta["matched"] == len(expected(events, ast.Exists("status")))
    table = execute(Q(ast.MatchAll(), (ast.Fields(("_id", "eventName")), ast.Head(1000))),
                    engine, None, None, limit=5)
    assert table.columns == ["_id", "eventName"] and len(table.rows) == 1000  # tables are whole


def test_differential_execute_equals_the_predicate(corpus):
    """`execute` returns exactly the predicate's matches, newest first, for every filter, and
    a `stats` after it gives what `run_stages` gives, whichever path was taken."""
    engine, events = corpus
    stage = ast.Stats((count(), ast.Agg("max", "bytes", None, "m")), ("eventName",))
    pushed = scanned = 0
    for number, node in enumerate(random_filters(events, 250, seed=11)):
        want = expected(events, node)
        result = execute(Q(node), engine, None, None, limit=len(events) + 1)
        assert sorted(ids(result)) == sorted(event["_id"] for event in want), \
            "filter %r\nmeta %r" % (node, result.meta)
        assert [e["_time"] for e in result.events] == [e["_time"] for e in want], repr(node)
        assert result.meta["matched"] == len(want) and not result.meta["partial"]
        if number % 3 == 0:
            table = execute(Q(node, (stage,)), engine, None, None)
            assert table.rows == run_stages(want, (stage,)).rows, \
                "filter %r\nmeta %r" % (node, table.meta)
            pushed += table.meta["pushdown"]
            scanned += not table.meta["pushdown"]
    assert pushed > 10 and scanned > 10


def test_indexes_patterns_and_errors():
    engine = FakeEngine()
    engine.add("prod-a", [{"_id": "a1", "_time": "2026-12-20T10:00:00.000Z"}])
    engine.add("prod-b", [{"_id": "b1", "_time": "2026-12-20T10:00:01.000Z"}])
    engine.add("dev", [{"_id": "d1", "_time": "2026-12-20T10:00:02.000Z"}])

    def run(indexes, **more):
        return ids(execute(Q(ast.MatchAll(), (), tuple(indexes)), engine, None, None, **more))

    assert run(()) == ["d1", "b1", "a1"]
    assert run(("prod-*",)) == ["b1", "a1"]
    assert run(("dev", "prod-a", "dev")) == ["d1", "a1"]
    assert engine.calls[-1][0] == ["dev", "prod-a"]  # names without the engine prefix
    assert run(("nothing-*",)) == []
    with pytest.raises(QueryError):
        run(("missing",))
    assert run((), allowed_indexes=["prod-a", "dev"]) == ["d1", "a1"]
    assert run(("prod-*",), allowed_indexes=["prod-a"]) == ["a1"]
    assert run((), allowed_indexes=[]) == []
    with pytest.raises(QueryError):
        run(("prod-b",), allowed_indexes=["prod-a"])
    with pytest.raises(QueryError):
        run(("dev", "prod-b"), allowed_indexes=["dev"])
    empty = execute(Q(ast.MatchAll(), (ast.Stats((count(),)),)), engine, None, None, allowed_indexes=[])
    assert empty.rows == [[0]] and "no index to search" in empty.meta["notes"]


def test_resolve_time_bound():
    start, end = 1797760800, 1797764400
    assert resolve_time_bound("@start", start, end) == start
    assert resolve_time_bound("@end", start, end) == end
    assert resolve_time_bound("@start-30d", start, end) == start - 30 * 86400
    assert resolve_time_bound("@end-1h", start, end) == end - 3600
    assert resolve_time_bound("@start+15m", start, end) == start + 900
    assert resolve_time_bound("-7d", start, end) == end - 7 * 86400
    assert resolve_time_bound("+30s", start, end) == end + 30
    assert resolve_time_bound("2026-12-20T10:00:00Z", start, end) == 1797760800
    assert resolve_time_bound("2026-12-20T12:00:00+02:00", None, None) == 1797760800
    for bad in ("", "yesterday", "@start-", "@start 5", "@middle", "-7 parsecs", "@end-1x", None, 5):
        with pytest.raises(QueryError):
            resolve_time_bound(bad, start, end)
    with pytest.raises(QueryError):
        resolve_time_bound("@start-1h", None, end)
    with pytest.raises(QueryError):
        resolve_time_bound("-1h", start, None)


# --------------------------------------------------------------------------- subqueries

START, END = 1797760800, 1797764400  # 2026-12-20 10:00 to 11:00
GRANT = "user.account.privilege.grant"


def okta(key, when, who, tenant):
    return {"_id": key, "_time": when, "_type": "okta", "eventType": GRANT,
            "actor": {"alternateId": who}, "tenant": tenant}


def trail(key, when, who, address, size, tenant):
    return {"_id": key, "_time": when, "_type": "aws:cloudtrail", "user": who, "ip": address,
            "bytes": size, "tenant": tenant}


STORY = [
    okta("g1", "2026-12-01T09:00:00.000Z", "alice", "a"),
    okta("g2", "2026-12-10T09:00:00.000Z", "bob", "b"),
    okta("g3", "2026-12-20T10:30:00.000Z", "carol", "a"),   # inside the main range
    okta("g4", "2026-10-01T09:00:00.000Z", "erin", "a"),    # more than 30 days before it
    okta("g5", "2026-12-11T09:00:00.000Z", "dave", "b"),    # another tenant's grant
    trail("c1", "2026-12-20T10:05:00.000Z", "alice", "198.51.100.7", 10, "a"),
    trail("c2", "2026-12-20T10:06:00.000Z", "bob", "203.0.113.9", 20, "b"),
    trail("c3", "2026-12-20T10:07:00.000Z", "carol", "198.51.100.8", 30, "a"),
    trail("c4", "2026-12-20T10:08:00.000Z", "dave", "10.0.0.5", 40, "a"),
    trail("c5", "2026-12-20T10:09:00.000Z", "alice", "203.0.113.77", 50, "a"),
    trail("c6", "2026-12-20T11:30:00.000Z", "alice", "198.51.100.7", 60, "a"),  # after the range
]
TRAIL = T("_type", "=", V("aws:cloudtrail"))
OKTA = T("_type", "=", V("okta"))
TOR = [{"ip": "203.0.113.0/24", "label": "tor"}, {"ip": "192.0.2.1", "label": "tor"}]


def grants(earliest="@start-30d", latest="@start", indexes=()):
    """{{ earliest=.. latest=.. _type=okta | stats count() by actor.alternateId | fields actor.alternateId }}"""
    return ast.Subquery(Q(OKTA, (ast.Stats((count(),), ("actor.alternateId",)),
                                 ast.Fields(("actor.alternateId",))), tuple(indexes)), earliest, latest)


@pytest.fixture()
def story():
    engine = FakeEngine()
    engine.add("main", STORY)
    return engine


def run_ids(engine, query, **more):
    return sorted(ids(execute(query, engine, START, END, **more)))


def test_in_subquery_with_its_own_time_range(story):
    query = Q(ast.And((TRAIL, ast.InSet("user", grants()))))
    assert run_ids(story, query) == ["c1", "c2", "c4", "c5"]  # alice, bob, dave were granted
    sub_call = story.calls[0]
    assert sub_call[2:] == (START - 30 * 86400, START)
    assert story.calls[-1][2:] == (START, END)
    # Without bounds the subquery searches the main range, where only carol was granted.
    assert run_ids(story, Q(ast.And((TRAIL, ast.InSet("user", grants(None, None)))))) == ["c3"]
    assert run_ids(story, Q(ast.And((TRAIL, ast.InSet("user", grants("2026-09-01T00:00:00Z", "-1h")))))) \
        == ["c1", "c2", "c4", "c5"]
    assert run_ids(story, Q(ast.And((TRAIL, ast.Not(ast.InSet("user", grants())))))) == ["c3"]
    with pytest.raises(QueryError):
        run_ids(story, Q(ast.InSet("user", grants("@end", "@start"))))


def test_let_tables_sets_and_lookup_tables(story):
    lets = (ast.Let("admins", grants()), ast.Let("tor", ast.LookupTable("tor_exit_nodes", "ip")))
    query = Q(ast.And((TRAIL, ast.InSet("user", ast.TableVar("admins")),
                       ast.Not(ast.InSet("ip", ast.TableVar("tor"))))), (), (), lets)
    assert run_ids(story, query, lookups={"tor_exit_nodes": TOR}) == ["c1", "c4"]

    class Table(object):  # a table object instead of a list
        def rows(self):
            return iter(TOR)

        def lookup(self, key):
            return None

    assert run_ids(story, query, lookups={"tor_exit_nodes": Table()}) == ["c1", "c4"]
    inline = Q(ast.And((TRAIL, ast.InSet("ip", ast.LookupTable("tor_exit_nodes", "ip")))))
    assert run_ids(story, inline, lookups={"tor_exit_nodes": TOR}) == ["c2", "c5"]
    first_column = Q(ast.InSet("user", ast.LookupTable("vip")))
    assert run_ids(story, first_column, lookups={"vip": [{"name": "carol", "x": 1}, {"name": "dave"}]}) \
        == ["c3", "c4"]
    assert run_ids(story, first_column, lookups={"vip": []}) == []
    with pytest.raises(QueryError):
        run_ids(story, inline, lookups={})
    with pytest.raises(QueryError):
        run_ids(story, Q(ast.InSet("ip", ast.LookupTable("tor_exit_nodes", "nope"))),
                lookups={"tor_exit_nodes": TOR})


def test_toscalar_and_scalar_lets(story):
    lets = (ast.Let("total", ast.ToScalar(ast.Subquery(Q(TRAIL, (ast.Stats((count(),)),))))),
            ast.Let("limit", ast.Binary("*", ast.Lit(1), ast.Lit(1))),
            ast.Let("double", ast.Binary("*", ast.Var("limit"), ast.Lit(2))))
    stages = (ast.Stats((count("n"),), ("user",)),
              ast.Eval("pct", ast.Binary("/", ast.Binary("*", ast.Lit(100), ast.Col("n")), ast.Var("total"))),
              ast.Where(ast.Binary(">", ast.Col("n"), ast.Var("limit"))),
              ast.Eval("d", ast.Var("double")))
    result = execute(Q(TRAIL, stages, (), lets), story, START, END)
    assert result.columns == ["user", "n", "pct", "d"]
    assert result.rows == [["alice", 2, 40.0, 2]]
    inline = (ast.Where(ast.Binary(">", ast.Col("bytes"), ast.ToScalar(
        ast.Subquery(Q(TRAIL, (ast.Stats((ast.Agg("avg", "bytes", None, "mean"), count())),))), "mean"))),)
    assert run_ids(story, Q(TRAIL, inline)) == ["c4", "c5"]  # above the average of 30
    nothing = ast.ToScalar(ast.Subquery(Q(T("_type", "=", V("none")), (ast.Fields(("user",)),))))
    result = execute(Q(TRAIL, (ast.Eval("x", nothing), ast.Fields(("x",)), ast.Head(1))), story, START, END)
    assert result.rows == [[None]]
    assert execute(Q(TRAIL, (ast.Eval("x", ast.ToScalar(ast.LookupTable("t"), "b")), ast.Fields(("x",)),
                             ast.Head(1))), story, START, END, lookups={"t": [{"a": 1, "b": "two"}]}).rows \
        == [["two"]]


def test_join_on_a_subquery_and_on_tables(story):
    granted = ast.Subquery(Q(OKTA, (ast.Stats((count("grants"),), ("actor.alternateId",)),)),
                           "@start-30d", "@start")
    stages = (ast.Stats((count("n"),), ("user",)),
              ast.Join("inner", granted, "user", "actor.alternateId", "o"))
    result = execute(Q(TRAIL, stages), story, START, END)
    assert result.columns == ["user", "n", "o.grants"]
    assert result.rows == [["alice", 2, 1], ["bob", 1, 1], ["dave", 1, 1]]
    left = execute(Q(TRAIL, (stages[0], ast.Join("left", granted, "user", "actor.alternateId", None))),
                   story, START, END)
    assert left.rows == [["alice", 2, 1], ["bob", 1, 1], ["carol", 1, None], ["dave", 1, 1]]
    lets = (ast.Let("g", granted), ast.Let("tor", ast.LookupTable("tor_exit_nodes")))
    anti = execute(Q(TRAIL, (stages[0], ast.Join("anti", ast.TableVar("g"), "user", "actor.alternateId")),
                     (), lets), story, START, END, lookups={"tor_exit_nodes": TOR})
    assert anti.rows == [["carol", 1]]
    # Event rows joined with a `let` lookup table (a network key) and with a table object.
    tagged = execute(Q(TRAIL, (ast.Join("inner", ast.TableVar("tor"), "ip", "ip", "t"),), (), lets),
                     story, START, END, lookups={"tor_exit_nodes": TOR})
    assert sorted(ids(tagged)) == ["c2", "c5"] and tagged.events[0]["t"]["label"] == "tor"

    class Assets(object):
        key = "user"

        def rows(self):
            return [{"user": "alice", "team": "sec"}]

        def lookup(self, key):
            return {"user": "alice", "team": "sec"} if key == "alice" else None

    looked = execute(Q(TRAIL, (stages[0], ast.Join("left", ast.LookupTable("assets"), "user", "user"))),
                     story, START, END, lookups={"assets": Assets()})
    assert looked.rows[0] == ["alice", 2, "sec"] and looked.rows[1] == ["bob", 1, None]
    caller = {"tor_exit_nodes": TOR}
    execute(Q(TRAIL, stages), story, START, END, lookups=caller)
    assert list(caller) == ["tor_exit_nodes"]  # the caller's mapping is not changed


def test_subquery_limits_are_errors(story, monkeypatch):
    def many(number):
        return Q(ast.And(tuple(ast.InSet("user", grants()) for _ in range(number))))

    assert run_ids(story, many(16)) == ["c1", "c2", "c4", "c5"]
    with pytest.raises(QueryError, match="16"):
        run_ids(story, many(17))

    def nested(depth):
        inner = Q(OKTA, (ast.Fields(("actor.alternateId",)),))
        for _ in range(depth - 1):
            inner = Q(ast.InSet("actor.alternateId", ast.Subquery(inner, "@start-30d", "@start")),
                      (ast.Fields(("actor.alternateId",)),))
        return Q(ast.InSet("user", ast.Subquery(inner, "@start-30d", "@start")))

    assert run_ids(story, nested(3)) == ["c1", "c2", "c4", "c5", "c6"][:4]
    with pytest.raises(QueryError, match="nested"):
        run_ids(story, nested(4))

    monkeypatch.setattr(execute_module, "MAX_SUBQUERY_ROWS", 2)
    with pytest.raises(QueryError, match="rows"):
        run_ids(story, Q(ast.InSet("user", grants())))
    monkeypatch.undo()
    monkeypatch.setattr(execute_module, "MAX_SET_VALUES", 2)
    with pytest.raises(QueryError, match="set"):
        run_ids(story, Q(ast.InSet("user", grants())))
    with pytest.raises(QueryError, match="set"):
        run_ids(story, Q(ast.InSet("ip", ast.LookupTable("big", "ip"))),
                lookups={"big": [{"ip": "10.0.0.%d" % n} for n in range(3)]})
    monkeypatch.undo()
    # A subquery that would be cut short by max_scan is an error, not a shorter set.
    scanning = ast.Subquery(Q(OKTA, (ast.Fields(("actor.alternateId",)),)), "@start-30d", "@start")
    assert run_ids(story, Q(ast.And((TRAIL, ast.InSet("user", scanning))))) == ["c1", "c2", "c4", "c5"]
    with pytest.raises(QueryError, match="read more than"):
        run_ids(story, Q(ast.And((TRAIL, ast.InSet("user", scanning)))), max_scan=2)


def test_binding_errors(story):
    table, scalar = ast.Let("t", grants()), ast.Let("s", ast.Lit(5))
    bad = [
        Q(ast.MatchAll(), (), (), (scalar, scalar)),                                    # bound twice
        Q(ast.MatchAll(), (ast.Where(ast.Binary(">", ast.Col("bytes"), ast.Var("x"))),)),  # unknown
        Q(ast.MatchAll(), (ast.Where(ast.Binary(">", ast.Col("bytes"), ast.Var("t"))),), (), (table,)),
        Q(ast.InSet("user", ast.TableVar("s")), (), (), (scalar,)),                     # a value
        Q(ast.InSet("user", ast.TableVar("nope"))),
        Q(ast.MatchAll(), (ast.Join("left", ast.TableVar("nope"), "user", "user"),)),
        Q(ast.MatchAll(), (ast.Join("left", ast.LookupTable("nope"), "user", "user"),)),
    ]
    for query in bad:
        with pytest.raises(QueryError):
            execute(query, story, START, END)
    with pytest.raises(QueryError):
        execute("user:alice", story, START, END)


# --------------------------------------------------------------------------- access control

ONLY_A = T("tenant", "=", V("a"))


def test_restrict_is_anded_into_the_main_query(story):
    assert run_ids(story, Q(TRAIL)) == ["c1", "c2", "c3", "c4", "c5"]
    assert run_ids(story, Q(TRAIL), restrict=ONLY_A) == ["c1", "c3", "c4", "c5"]
    assert run_ids(story, Q(ast.MatchAll()), restrict=ONLY_A) == ["c1", "c3", "c4", "c5", "g3"]
    counted = execute(Q(TRAIL, (ast.Stats((count(),), ("tenant",)),)), story, START, END, restrict=ONLY_A)
    assert counted.rows == [["a", 4]] and counted.meta["pushdown"] is True
    # An `or` in the query cannot step around the restriction.
    assert run_ids(story, Q(ast.Or((TRAIL, T("tenant", "=", V("b"))))), restrict=ONLY_A) \
        == ["c1", "c3", "c4", "c5"]


def test_a_subquery_cannot_read_a_row_the_restriction_hides(story):
    """dave's grant (g5) belongs to tenant b. Tenant a holds an event by dave (c4). If the
    subquery ran without the restriction, c4 would be returned and reveal g5."""
    query = Q(ast.And((TRAIL, ast.InSet("user", grants()))))
    assert "c4" in run_ids(story, query)                       # unrestricted: the leak is visible
    before = len(story.calls)
    assert run_ids(story, query, restrict=ONLY_A) == ["c1", "c5"]
    for indexes, body, start, end in story.calls[before:]:
        assert "'tenant'" in repr(body["query"]), "a request went out without the restriction"
    # The same through a let binding, toscalar, a join and a nested subquery.
    lets = (ast.Let("admins", grants()),)
    assert run_ids(story, Q(ast.And((TRAIL, ast.InSet("user", ast.TableVar("admins")))), (), (), lets),
                   restrict=ONLY_A) == ["c1", "c5"]
    total = ast.ToScalar(ast.Subquery(Q(OKTA, (ast.Stats((count(),)),)), "@start-30d", "@start"))
    seen = execute(Q(TRAIL, (ast.Eval("grants", total), ast.Fields(("grants",)), ast.Head(1))),
                   story, START, END, restrict=ONLY_A)
    assert seen.rows == [[1]]                                   # g1 only; 3 without the restriction
    assert execute(Q(TRAIL, (ast.Eval("grants", total), ast.Fields(("grants",)), ast.Head(1))),
                   story, START, END).rows == [[3]]
    granted = ast.Subquery(Q(OKTA, (ast.Stats((count("grants"),), ("actor.alternateId",)),)),
                           "@start-30d", "@start")
    joined = execute(Q(TRAIL, (ast.Stats((count("n"),), ("user",)),
                               ast.Join("inner", granted, "user", "actor.alternateId", "o"))),
                     story, START, END, restrict=ONLY_A)
    assert joined.rows == [["alice", 2, 1]]
    inner = Q(ast.InSet("actor.alternateId", ast.Subquery(
        Q(OKTA, (ast.Fields(("actor.alternateId",)),)), "@start-30d", "@start")),
        (ast.Fields(("actor.alternateId",)),))
    nested = Q(ast.And((TRAIL, ast.InSet("user", ast.Subquery(inner, "@start-30d", "@start")))))
    assert "c4" in run_ids(story, nested)
    assert run_ids(story, nested, restrict=ONLY_A) == ["c1", "c5"]


def test_allowed_indexes_apply_to_subqueries():
    engine = FakeEngine()
    engine.add("main", [event for event in STORY if event["_id"] != "g5"])
    engine.add("secret", [STORY[4]])  # dave's grant lives in an index the caller may not read
    query = Q(ast.And((TRAIL, ast.InSet("user", grants()))))
    assert "c4" in run_ids(engine, query)                                   # may read everything
    assert run_ids(engine, query, allowed_indexes=["main"]) == ["c1", "c2", "c5"]
    assert all(indexes == ["main"] for indexes, _, _, _ in engine.calls[-2:])
    everything = Q(ast.And((TRAIL, ast.InSet("user", grants(indexes=("*",))))))
    assert run_ids(engine, everything, allowed_indexes=["main"]) == ["c1", "c2", "c5"]
    named = Q(ast.And((TRAIL, ast.InSet("user", grants(indexes=("secret",))))))
    assert run_ids(engine, named) == ["c4"]
    before = len(engine.calls)
    with pytest.raises(QueryError, match="may not read"):
        run_ids(engine, named, allowed_indexes=["main"])
    assert len(engine.calls) == before                                      # nothing was searched
    lets = (ast.Let("total", ast.ToScalar(ast.Subquery(Q(OKTA, (ast.Stats((count(),)),), ("secret",))))),)
    with pytest.raises(QueryError, match="may not read"):
        execute(Q(TRAIL, (), (), lets), engine, START, END, allowed_indexes=["main"])
    joined = Q(TRAIL, (ast.Join("inner", ast.Subquery(Q(OKTA, (), ("secret",))), "user", "actor.alternateId"),))
    with pytest.raises(QueryError, match="may not read"):
        execute(joined, engine, START, END, allowed_indexes=["main"])
    with pytest.raises(QueryError, match="may not read"):
        execute(Q(TRAIL, (), ("secret",)), engine, START, END, allowed_indexes=["main"])


def test_with_the_parser_end_to_end(story):
    parse = pytest.importorskip("trailgrep.query.parser").parse
    query = parse('''
        let admins = {{ earliest=@start-30d latest=@start _type=okta eventType=user.account.privilege.grant
                        | stats count() by actor.alternateId | fields actor.alternateId }};
        let tor = lookuptable("tor_exit_nodes", "ip");
        let total = toscalar({{ _type=aws:cloudtrail | count }});
        let floor = 1 * 1;
        _type=aws:cloudtrail user in $admins not ip in $tor
        | stats count() as n, sum(bytes) as bytes by user
        | eval pct = 100 * n / $total
        | where n >= $floor
        | sort -bytes''')
    result = execute(query, story, START, END, lookups={"tor_exit_nodes": TOR})
    assert result.columns == ["user", "n", "bytes", "pct"]
    assert result.rows == [["dave", 1, 40, 20.0], ["alice", 1, 10, 20.0]]
    restricted = execute(query, story, START, END, lookups={"tor_exit_nodes": TOR}, restrict=ONLY_A)
    assert restricted.rows == [["alice", 1, 10, 25.0]]
    from trailgrep.query import execute as lazy_name
    assert lazy_name(parse("user:alice | count"), story, START, END).rows == [[2]]


# --------------------------------------------------------------------------- index profiles


@pytest.mark.parametrize("profile", ["lean", "compact"])
def test_other_index_profiles_return_the_same_results(profile):
    """event-model.md section 7: results are the same on every profile; what changes is how
    much the engine answers alone. The fake refuses what such an index cannot answer."""
    events = make_corpus(600, seed=5)
    full, other = FakeEngine(), FakeEngine()
    full.add("main", events)
    other.create_index("main", profile=profile)
    other.add("main", events)
    for node in random_filters(events, count=80, seed=31):
        want = sorted(event["_id"] for event in expected(events, node))
        result = execute(Q(node), other, None, None, limit=10000)
        assert sorted(ids(result)) == want, repr(node)
    shapes = [
        (T("eventName", "=", V("GetObject")), (ast.Stats((count(), ast.Agg("sum", "bytes", None, "b")),
                                                         ("userIdentity.userName",)),), True),
        (ast.MatchAll(), (ast.Timechart(300, (count(),), None),), True),
        (T("_type", "=", V("aws:cloudtrail")), (ast.Top(5, ("eventName",), False),), True),
        # Value expansion: a term on a field of text is exact without tokens per field.
        (T("eventName", ":", V("getobject")), (ast.Stats((count(),), ("status",)),), True),
        (T("userAgent", ":", V("*cli*")), (ast.Stats((count(),)),), True),
        (T("mixed", ":", V("alpha")), (ast.Stats((count(),)),), False),  # text and numbers: checked
        (ast.MatchAll(), (ast.Stats((ast.Agg("sum", "mixed", None, "m"),)),), False),  # text: guard
    ]
    for node, stages, pushed in shapes:
        a = execute(Q(node, stages), other, None, None)
        b = execute(Q(node, stages), full, None, None)
        assert (a.columns, a.rows) == (b.columns, b.rows), repr(stages)
        assert a.meta["pushdown"] is pushed, repr(stages)
    assert any("{'range': {'mixed': {'gte': ''}}}" in repr(body) for _, body, _, _ in other.calls)
    assert not any("wildcard': {'mixed'" in repr(body) for _, body, _, _ in other.calls)
    phrase = execute(Q(T(None, ":", V("Access Denied"))), other, None, None, limit=10000)
    assert phrase.meta["exact"] is (profile == "lean")


def test_a_search_over_several_indexes_uses_what_they_all_can_answer():
    events = make_corpus(300, seed=9)
    engine = FakeEngine()
    engine.add("full", events[:150])
    engine.create_index("lean", profile="lean")
    engine.add("lean", events[150:])
    node = T("eventName", ":", V("getobject"))
    want = sorted(event["_id"] for event in expected(events, node))
    both = execute(Q(node), engine, None, None, limit=10000)
    assert sorted(ids(both)) == want and both.meta["exact"] is True  # by value expansion
    only_full = execute(Q(node, (), ("full",)), engine, None, None, limit=10000)
    assert only_full.meta["exact"] is True
    assert sorted(ids(only_full)) == sorted(event["_id"] for event in expected(events[:150], node))

    class NoProfiles(object):  # an engine without index_caps is treated as `full`
        def search(self, indexes, body, start=None, end=None):
            return full.search(indexes, body, start, end)

        def list_indexes(self):
            return full.list_indexes()

    full = FakeEngine()
    full.add("main", events)
    assert execute(Q(node), NoProfiles(), None, None, limit=10000).meta["exact"] is True


# --------------------------------------------------------------------------- long values


def long_story():
    big = "aws-cli/2.0 " + "x" * 300
    events = [{"_id": "e%02d" % n, "_time": "2026-12-20T10:00:%02d.000Z" % n,
               "userAgent": ["aws-cli/2.0.1", "Mozilla/5.0", big][n % 3] if n < 12 else "curl/8",
               "eventName": ["GetObject", "GetBucketAcl", "PutObject"][n % 3], "bytes": n}
              for n in range(30)]
    engine = FakeEngine()
    engine.add("main", events)
    return engine, newest_first(events)


def test_a_group_by_does_not_drop_values_of_255_bytes_or_more():
    """The engine has no bucket for such a value. Few events: read the rows. Too many for
    the scan limit: the engine's groups, marked approximate, with a count in the notes."""
    engine, events = long_story()
    stages = (ast.Stats((count(),), ("userAgent",)),)
    result = execute(Q(ast.MatchAll(), stages), engine, None, None)
    want = run_stages(events, stages)
    assert result.rows == want.rows and len(result.rows) == 4
    assert result.meta["pushdown"] is False and result.meta["approximate"] is False
    assert any("4 events hold a value of 255 bytes or more in userAgent" in note
               for note in result.meta["notes"])
    capped = execute(Q(ast.MatchAll(), stages), engine, None, None, max_scan=10)
    assert capped.meta["pushdown"] is True and capped.meta["approximate"] is True
    assert len(capped.rows) == 3 and capped.meta["matched"] == 30
    assert any("4 events" in note and "missing from the groups" in note and "scan limit of 10" in note
               for note in capped.meta["notes"])
    assert capped.meta["partial"] is True and capped.meta["exact"] is False and capped.meta["more"] is True
    # Groups on a field without long values, and a filter that leaves them out, push down.
    by_name = execute(Q(ast.MatchAll(), (ast.Stats((count(),), ("eventName",)),)), engine, None, None)
    assert by_name.meta["pushdown"] is True and not by_name.meta["notes"]
    curl = execute(Q(T("userAgent", "=", V("curl/8")), stages), engine, None, None)
    assert curl.meta["pushdown"] is True and curl.rows == [["curl/8", 18]]
    top = execute(Q(ast.MatchAll(), (ast.Top(2, ("userAgent",)),)), engine, None, None)
    assert top.rows == run_stages(events, (ast.Top(2, ("userAgent",)),)).rows and top.meta["pushdown"] is False
    text = execute(Q(ast.MatchAll(), (ast.Stats((ast.Agg("max", "userAgent", None, "m"),)),)), engine, None, None)
    assert text.meta["pushdown"] is False       # text in an aggregated field, long or not


def test_a_prefix_is_exact_when_no_event_in_range_holds_a_long_value():
    engine, events = long_story()
    stages = (ast.Stats((count(),)),)
    names = T("eventName", "=", V("Get*"))
    before = len(engine.calls)
    result = execute(Q(names, stages), engine, None, None)
    assert result.rows == [[20]] and result.meta["pushdown"] is True and result.meta["exact"] is True
    assert engine.calls[before][1]["query"] == {"terms": {"_long": ["eventName"]}}
    assert "_long" not in repr(engine.calls[-1][1])
    agents = T("userAgent", "=", V("aws-cli*"))
    result = execute(Q(agents, stages), engine, None, None)
    assert result.rows == [[8]] and result.meta["pushdown"] is False and result.meta["exact"] is False
    assert result.meta["scanned"] == 8                    # the short ones and the four long ones
    late = execute(Q(agents, stages), engine, 1797760800 + 12, None)   # no long value from 10:00:12
    assert late.rows == [[0]] and late.meta["pushdown"] is True and late.meta["exact"] is True
    events_only = execute(Q(ast.Not(agents)), engine, None, None, limit=100)
    assert sorted(ids(events_only)) == sorted(e["_id"] for e in expected(events, ast.Not(agents)))
    present = execute(Q(ast.Exists("userAgent"), stages), engine, None, None)
    assert present.rows == [[30]] and present.meta["pushdown"] is True


def test_an_index_made_before_long_existed_is_never_asked_for_it():
    engine = FakeEngine()
    engine.create_index("main")
    engine.set_caps("main", engine.index_caps("main")._replace(long_paths=False))
    events = long_story()[1]
    engine.add("main", events)
    result = execute(Q(T("eventName", "=", V("Get*")), (ast.Stats((count(),), ("userAgent",)),)),
                     engine, None, None)
    assert result.meta["pushdown"] is True and result.meta["exact"] is True
    assert not any("_long" in repr(body) for _, body, _, _ in engine.calls)   # the fake would refuse
    assert len(result.rows) == 3                                               # today's behaviour
    with pytest.raises(EngineError):
        engine.search(["main"], {"query": {"term": {"_long": "userAgent"}}})


# --------------------------------------------------------------------------- past one page


def big_corpus(count, indexes=("main",)):
    """Events for paging tests: 400 share each second, half match `errorCode:AccessDenied`,
    and the indexes take turns so that every timestamp is spread over all of them."""
    engine = FakeEngine()
    engine.lazy_totals = True  # as the real engine: no true count unless it is asked for
    events = []
    for name in indexes:
        engine.create_index(name, profile="lean")
    for n in range(count):
        event = {"_id": "e%05d" % n, "_time": "2026-12-20T10:%02d:%02d.000Z" % (n // 24000, n // 400 % 60),
                 "errorCode": "AccessDenied" if n % 2 == 0 else "Throttling",
                 "user": {"name": "alice" if n % 3 == 0 else "bob"}, "n": n}
        events.append(event)
        engine.add(indexes[n % len(indexes)], [event])
    return engine, events


@pytest.mark.parametrize("indexes", [("main",), ("east", "west")])
def test_a_limit_above_one_page_reads_every_page(indexes):
    """More than 10,000 matching events, 400 on each timestamp, for a filter the engine
    answers alone and for one whose rows are checked: no event is lost or doubled, on one
    index and on two."""
    engine, events = big_corpus(25000, indexes)
    for node, exact in ((T("errorCode", "=", V("AccessDenied")), True),
                        (T("user.*", ":", V("bob")), False),  # a field glob: rows are checked
                        (ast.MatchAll(), True)):
        want = [event["_id"] for event in expected(events, node)]
        assert len(want) > 12000
        result = execute(Q(node), engine, None, None, limit=50000, max_scan=2000000)
        got = ids(result)
        assert len(got) == len(set(got)), "an event came twice"
        assert sorted(got) == sorted(want), "events were lost"
        assert [e["_time"] for e in result.events] == sorted((e["_time"] for e in result.events), reverse=True)
        meta = result.meta
        assert meta["exact"] is exact and meta["partial"] is False and meta["more"] is False
        assert meta["matched"] == len(want) and not [note for note in meta["notes"] if "incomplete" in note]
        # A limit inside the result: that many events, and the truth about the rest.
        cut = execute(Q(node), engine, None, None, limit=10500, max_scan=2000000)
        assert ids(cut) == got[:10500]
        assert cut.meta["more"] is True and cut.meta["partial"] is False
        assert cut.meta["matched"] == (len(want) if exact else 10500)
    sizes = [body["size"] for _, body, _, _ in engine.calls if body.get("size")]
    assert max(sizes) == 10000  # the engine's largest page


def test_matched_is_the_true_total_and_more_tells_about_the_rest():
    engine, events = big_corpus(3000)
    exact = T("errorCode", "=", V("AccessDenied"))
    checked = ast.And((exact, T("user.*", ":", V("alice"))))
    total, some = len(expected(events, exact)), len(expected(events, checked))
    assert (total, some) == (1500, 500)
    # The engine answers alone: its count is the total, whatever the limit.
    for limit, more in ((100, True), (1499, True), (1500, False), (5000, False), (0, True)):
        meta = execute(Q(exact), engine, None, None, limit=limit).meta
        assert (meta["matched"], meta["more"], meta["partial"]) == (total, more, False), limit
    # Rows are checked: `matched` is what was read; `more` when hits were left unread.
    meta = execute(Q(checked), engine, None, None, limit=100).meta
    assert (meta["matched"], meta["more"], meta["exact"]) == (100, True, False)
    meta = execute(Q(checked), engine, None, None, limit=5000).meta
    assert (meta["matched"], meta["more"]) == (some, False)
    meta = execute(Q(checked), engine, None, None, limit=0).meta
    assert (meta["matched"], meta["more"]) == (0, True)
    # The last matching event is the last hit: nothing is left, and `more` says so.
    last = T("n", "<", V("300"))
    meta = execute(Q(last), engine, None, None, limit=300).meta
    assert (meta["matched"], meta["more"]) == (300, False)
    assert execute(Q(T("n", "<", V("0"))), engine, None, None, limit=0).meta["more"] is False
    # `max_scan` stops a read: `partial`, and `more` with it.
    meta = execute(Q(checked), engine, None, None, limit=5000, max_scan=200).meta
    assert meta["partial"] is True and meta["more"] is True and meta["matched"] == 200 < some
    meta = execute(Q(exact), engine, None, None, limit=5000, max_scan=700).meta
    assert meta["partial"] is True and meta["more"] is True and meta["matched"] == total
    # `head` asks for its own number of events; only the limit cuts a result short.
    meta = execute(Q(exact, (ast.Head(5),)), engine, None, None, limit=100).meta
    assert (meta["matched"], meta["more"]) == (total, False)
    assert execute(Q(exact, (ast.Head(500),)), engine, None, None, limit=100).meta["more"] is True
    # Stages that keep events: the limit cuts what they return.
    kept = execute(Q(exact, (ast.Sort((ast.SortKey("n", False),)),)), engine, None, None, limit=10)
    assert len(kept.events) == 10 and kept.meta["more"] is True and kept.meta["matched"] == total
    whole = execute(Q(exact, (ast.Sort((ast.SortKey("n", False),)),)), engine, None, None, limit=1500)
    assert len(whole.events) == 1500 and whole.meta["more"] is False
    table = execute(Q(exact, (ast.Stats((count(),)),)), engine, None, None, limit=1)
    assert table.rows == [[total]] and table.meta["more"] is False


def test_an_engine_that_hands_out_fewer_hits_than_it_counted_is_not_passed_over():
    engine, events = big_corpus(900)

    class Short(object):
        """Counts every hit and returns at most 250 of them, without a word."""

        def search(self, indexes, body, start=None, end=None):
            response = engine.search(indexes, body, start, end)
            if "search_after" in body:
                response["hits"]["hits"] = []
            return response

        def list_indexes(self):
            return engine.list_indexes()

    old = (execute_module.MIN_PAGE, execute_module.MAX_PAGE)
    execute_module.MIN_PAGE = execute_module.MAX_PAGE = 250
    try:
        result = execute(Q(ast.MatchAll()), Short(), None, None, limit=5000)
    finally:
        execute_module.MIN_PAGE, execute_module.MAX_PAGE = old
    assert len(result.events) == 250 and result.meta["matched"] == 900
    assert result.meta["partial"] is True and result.meta["more"] is True
    assert any("250 of the 900" in note for note in result.meta["notes"])


# --------------------------------------------------------------------------- _index


def test_events_carry_the_index_they_came_from():
    events = make_corpus(120, seed=3)
    engine = FakeEngine()
    engine.add("east", events[:70])
    engine.create_index("west", profile="lean")
    engine.add("west", events[70:])
    home = dict((event["_id"], "east" if n < 70 else "west") for n, event in enumerate(events))
    for node in (ast.MatchAll(), T("eventName", ":", V("getobject")), INEXACT):
        result = execute(Q(node), engine, None, None, limit=1000)
        assert result.events and all(event["_index"] == home[event["_id"]] for event in result.events)
    one = execute(Q(ast.MatchAll(), (), ("west",)), engine, None, None, limit=5)
    assert [event["_index"] for event in one.events] == ["west"] * 5
    assert "_index" not in engine.events("west")[0]  # the stored events are untouched
    # A stage sees the field. The engine has none: a group by it is one aggregation per index.
    by_index = execute(Q(ast.MatchAll(), (ast.Stats((count(),), ("_index",)),)), engine, None, None)
    assert by_index.rows == [["east", 70], ["west", 50]] and by_index.meta["pushdown"] is True
    # No filter sees it: a bare term or a field glob with the name of the index finds nothing.
    for node in (T(None, ":", V("east")), T("*", ":", V("east")), T("_*", "=", V("west"))):
        assert execute(Q(node), engine, None, None, limit=1000).events == []
        assert not any(compile_predicate(node)(event) for event in one.events)

    class Bare(object):  # an engine whose hits name no index: known when one index is searched
        def search(self, indexes, body, start=None, end=None):
            response = engine.search(indexes, body, start, end)
            for hit in response["hits"]["hits"]:
                del hit["_index"]
            return response

        def list_indexes(self):
            return engine.list_indexes()

    assert execute(Q(ast.MatchAll(), (), ("east",)), Bare(), None, None, limit=3).events[0]["_index"] == "east"
    assert "_index" not in execute(Q(ast.MatchAll()), Bare(), None, None, limit=3).events[0]


# --------------------------------------------------------------------------- field kinds


class NoKinds(object):
    """An engine without `field_types`: every kind of value is possible in every field."""

    def __init__(self, engine):
        self.engine = engine

    def search(self, indexes, body, start=None, end=None):
        return self.engine.search(indexes, body, start, end)

    def list_indexes(self):
        return self.engine.list_indexes()

    def index_caps(self, name):
        return self.engine.index_caps(name)


def dated_story(profile=None):
    from test_query_enginefilter import DATE_DOCS
    events = [dict(event, status=200 + n, seen=event["when"] if n % 2 else "never") for n, event in enumerate(DATE_DOCS)]
    engine = FakeEngine()
    engine.create_index("main", profile=profile)
    engine.add("main", events)
    return engine, newest_first(events)


def test_field_kinds_are_asked_once_and_decide_what_is_exact():
    engine, events = dated_story()
    whole = T("status", ">=", V("203"))
    result = execute(Q(whole), engine, 1797760000, 1797770000, limit=100)
    assert result.meta["exact"] is True and sorted(ids(result)) == sorted(e["_id"] for e in expected(events, whole))
    assert engine.kind_calls == [(["main"], ["status"], 1797760000, 1797770000)]
    assert result.meta["engine_queries"] == 2  # the kinds and the search
    # Without kinds a timestamp could satisfy the comparison as text: checked after the engine.
    blind = execute(Q(whole), NoKinds(engine), None, None, limit=100)
    assert blind.meta["exact"] is False and ids(blind) == ids(result)
    assert any("timestamps" in note for note in blind.meta["notes"])
    # A field that does hold timestamps.
    for node in (T("when", ":", V("2026")), ast.Not(T("when", ":", V("2026"))), T("when", "=", V("2026*")),
                 T("when", "=", V("2026-12-20T*")), T("when", ">", V("2026")), T("seen", "=", V("2026-12-20T10:00:00Z"))):
        for target in (engine, NoKinds(engine)):
            found = execute(Q(node), target, None, None, limit=100)
            assert sorted(ids(found)) == sorted(e["_id"] for e in expected(events, node)), repr(node)
            assert found.meta["exact"] is False and found.meta["matched"] == len(found.events)
    assert execute(Q(T("when", ":", V("year"))), engine, None, None).meta["exact"] is True
    # One call per query, for the fields of the filter and of a first stage that aggregates.
    del engine.kind_calls[:]
    stages = (ast.Stats((count(), ast.Agg("max", "status", None, "top")), ("seen",)),)
    execute(Q(ast.And((T("when", ":", V("2026")), ast.Exists("status"), T("_type", "=", V("t")),
                       T("o.*", ":", V("x")))), stages), engine, None, None)
    assert engine.kind_calls == [(["main"], ["seen", "status", "when"], None, None)]
    del engine.kind_calls[:]
    assert execute(Q(ast.MatchAll()), engine, None, None).meta["engine_queries"] == 1
    assert execute(Q(T("_type", "=", V("t"))), engine, None, None).meta["engine_queries"] == 1
    assert engine.kind_calls == []  # no dynamic field named: nothing to ask


def test_a_group_by_on_a_field_with_timestamps_is_not_pushed_down():
    """The engine's group key for a date value is the instant in UTC, not the string."""
    engine, events = dated_story()
    by_when = (ast.Stats((count(),), ("when",)),)
    response = engine.search(["main"], {"size": 0, "aggs": {"g": {"terms": {"field": "when", "size": 20}}}})
    keys = [bucket["key"] for bucket in response["aggregations"]["g"]["buckets"]]
    assert "2025-01-01T21:34:05Z" in keys and "2026-12-20T10:00:00.5Z" in keys  # not as written
    result = execute(Q(ast.MatchAll(), by_when), engine, None, None)
    assert result.rows == run_stages(events, by_when).rows and result.meta["pushdown"] is False
    assert any("when holds timestamps" in note for note in result.meta["notes"])
    top = execute(Q(ast.MatchAll(), (ast.Top(3, ("when",)),)), engine, None, None)
    assert top.meta["pushdown"] is False and top.rows == run_stages(events, (ast.Top(3, ("when",)),)).rows
    # A field without them is pushed down as before, with no note.
    by_status = (ast.Stats((count(),), ("status",)),)
    result = execute(Q(ast.MatchAll(), by_status), engine, None, None)
    assert result.meta["pushdown"] is True and result.meta["notes"] == []
    assert result.rows == run_stages(events, by_status).rows
    # A range that holds no timestamp in the field: the kinds say so, and it is pushed down.
    late = execute(Q(ast.MatchAll(), by_when), engine, 1797760804, None)
    assert late.meta["pushdown"] is True
    assert late.rows == run_stages([e for e in events if e["_time"] >= "2026-12-20T10:00:04"], by_when).rows
    # Kinds unknown: pushed down as before, and the note says what may differ.
    blind = execute(Q(ast.MatchAll(), by_status), NoKinds(engine), None, None)
    assert blind.meta["pushdown"] is True and any("timestamp" in note for note in blind.meta["notes"])
    # A number read from a field that also holds timestamps: aggregated in memory.
    mixed = (ast.Stats((ast.Agg("max", "when", None, "top"),)),)
    result = execute(Q(ast.MatchAll(), mixed), engine, None, None)
    assert result.meta["pushdown"] is False and result.rows == run_stages(events, mixed).rows


# --------------------------------------------------------------------------- value expansion


@pytest.mark.parametrize("profile", ["lean", "compact"])
def test_value_expansion_answers_field_terms_without_field_tokens(profile):
    """A term on a field of text is replaced by the values that satisfy it: exact, counted
    and grouped by the engine, with the results of the full profile."""
    events = make_corpus(800, seed=17)
    full, other = FakeEngine(), FakeEngine()
    full.add("main", events)
    other.create_index("main", profile=profile)
    other.add("main", events)
    token = T("eventName", ":", V("getobject"))
    nodes = [token, T("userAgent", ":", V("aws-cli")), T("userAgent", ":", V("*cli*")),
             T("userAgent", "=", V("aws-cli*")), T("userAgent", "=", V("*Python*")),
             T("userAgent", ":", V("aws* python*")), T("sourceIPAddress", "=", V("10.1.0.0/16")),
             T("eventName", ":", V("nosuchname")), ast.Not(token), ast.Not(T("userAgent", "=", V("*Python*"))),
             ast.Or((token, T("errorCode", ":", V("accessdenied")))),
             ast.And((T("userAgent", ":", V("python")), ast.Not(T("eventName", ":", V("get*")))))]
    stages = (ast.Stats((count(),), ("eventName",)),)
    for node in nodes:
        want = expected(newest_first(events), node)
        here = execute(Q(node), other, None, None, limit=10000)
        there = execute(Q(node), full, None, None, limit=10000)
        assert ids(here) == ids(there) and sorted(ids(here)) == sorted(e["_id"] for e in want), repr(node)
        assert here.meta["exact"] is True and here.meta["notes"] == [], repr(node)
        assert here.meta["matched"] == len(want) and here.meta["scanned"] == len(want)
        grouped = execute(Q(node, stages), other, None, None)
        assert grouped.meta["pushdown"] is True and grouped.meta["notes"] == [], repr(node)
        assert grouped.rows == run_stages(want, stages).rows
    # What it costs: the kinds, a count of long values, one list of values, then the search.
    before, asked = len(other.calls), len(other.kind_calls)
    result = execute(Q(token, (ast.Stats((count(),)),)), other, None, None)
    bodies = [body for _, body, _, _ in other.calls[before:]]
    assert len(other.kind_calls) == asked + 1 and result.meta["engine_queries"] == 4
    assert bodies[0]["query"] == {"term": {"_long": "eventName"}}
    assert bodies[1]["query"] == {"match_phrase": {"_all": "getobject"}}
    assert bodies[1]["aggs"] == {"values": {"terms": {"field": "eventName", "size": 1001}}}
    assert bodies[2]["query"] == {"bool": {"filter": [
        {"match_phrase": {"_all": "getobject"}},
        {"range": {"eventName": {"gte": "GetObject", "lte": "GetObject"}}}]}}
    assert result.rows == [[len(expected(events, token))]] and result.meta["pushdown"] is True
    # A term nothing satisfies matches nothing, and says so exactly.
    none = execute(Q(T("eventName", ":", V("nosuchname")), (ast.Stats((count(),)),)), other, None, None)
    assert none.rows == [[0]] and none.meta["exact"] is True


def test_value_expansion_falls_back_when_the_values_cannot_be_listed(monkeypatch):
    events = make_corpus(400, seed=21)
    big = "aws-cli/2.0 " + "x" * 300
    events.append({"_id": "long", "_time": "2026-12-20T11:30:00.000Z", "userAgent": big, "eventName": "GetObject"})
    events.append({"_id": "date", "_time": "2026-12-20T09:00:00.000Z", "errorCode": "2026-12-20T10:00:00Z"})
    engine = FakeEngine()
    engine.create_index("main", profile="lean")
    engine.add("main", events)
    events = newest_first(events)

    def checked(node, target=engine, start=None):
        result = execute(Q(node), target, start, None, limit=10000)
        want = [e for e in expected(events, node) if start is None or e["_time"] >= "2026-12-20T10:00:00"]
        assert sorted(ids(result)) == sorted(e["_id"] for e in want), repr(node)
        return result.meta

    token = T("eventName", ":", V("getobject"))
    assert checked(token)["exact"] is True
    # More distinct values than the limit.
    several = T("eventName", ":", V("*e*"))  # every name has an e: more values than two
    assert checked(several)["exact"] is True
    monkeypatch.setattr(execute_module, "MAX_EXPANDED_VALUES", 2)
    assert checked(token)["exact"] is True  # one value: still within the limit
    meta = checked(several)
    assert meta["exact"] is False and meta["notes"] != []
    monkeypatch.undo()
    # A string of 255 bytes or more in the field: no list of values would show it.
    assert checked(T("userAgent", ":", V("cli")))["exact"] is False
    assert "long" in ids(execute(Q(T("userAgent", ":", V("cli"))), engine, None, None, limit=10000))
    # A field that holds timestamps (group keys are not the strings), or numbers as well as text.
    assert checked(T("errorCode", ":", V("accessdenied")))["exact"] is False
    assert checked(T("mixed", ":", V("alpha")))["exact"] is False
    # ... but not in a time range without them: the kinds are those of the range.
    assert checked(T("errorCode", ":", V("accessdenied")), start=1797760800)["exact"] is True
    # An engine that cannot tell the kinds, and an index without `_long`.
    assert checked(token, NoKinds(engine))["exact"] is False
    old = FakeEngine()
    old.create_index("main", profile="lean")
    old.set_caps("main", old.index_caps("main")._replace(long_paths=False))
    old.add("main", events)
    assert checked(token, old)["exact"] is False
    assert not any("aggs" in body for _, body, _, _ in old.calls)
    # Only so many lists per query: the terms beyond that are checked after the engine.
    monkeypatch.setattr(execute_module, "MAX_EXPANSIONS", 1)
    both = ast.And((token, T("userIdentity.userName", ":", V("alice"))))
    before = len(engine.calls)
    assert checked(both)["exact"] is False
    assert sum(1 for _, body, _, _ in engine.calls[before:] if "aggs" in body) == 1
    monkeypatch.undo()
    assert checked(both)["exact"] is True
    # An engine that refuses the aggregation.
    class Refuses(NoKinds):
        def search(self, indexes, body, start=None, end=None):
            if "aggs" in body:
                raise EngineError("no aggregations today", status=400)
            return self.engine.search(indexes, body, start, end)

        def field_types(self, indexes, fields=None, start=None, end=None):
            return self.engine.field_types(indexes, fields, start, end)

    assert checked(token, Refuses(engine))["exact"] is False


@pytest.mark.parametrize("profile", ["lean", "compact"])
def test_a_token_on_a_field_of_whole_numbers_is_counted_by_the_engine(profile):
    """`status:200` without tokens per field: exact when the field holds whole numbers
    alone, through `_all` and checked after the engine otherwise."""
    events = [{"_id": "w%03d" % n, "_time": "2026-12-20T10:%02d:00.000Z" % (n % 60), "_type": "t",
               "status": (200, 404, -200, 500, 2000)[n % 5], "port": n % 3, "note": "port 200"} for n in range(120)]
    engine = FakeEngine()
    engine.create_index("main", profile=profile)
    engine.add("main", events)
    node = T("status", ":", V("200"))
    want = expected(newest_first(events), node)
    assert len(want) == 48  # 200 and -200
    result = execute(Q(node), engine, None, None, limit=1000)
    assert sorted(ids(result)) == sorted(e["_id"] for e in want)
    assert result.meta["exact"] is True and result.meta["notes"] == [] and result.meta["scanned"] == 48
    counted = execute(Q(node, (ast.Stats((count(),), ("port",)),)), engine, None, None)
    assert counted.meta["pushdown"] is True and counted.meta["exact"] is True
    assert counted.rows == run_stages(want, (ast.Stats((count(),), ("port",)),)).rows
    assert execute(Q(T("status", ":", V("007")), (ast.Stats((count(),)),)), engine, None, None).rows == [[0]]
    # One string in the field, short or long, and the term is checked after the engine.
    for extra in ("200 OK", "200 " + "x" * 300):
        other = FakeEngine()
        other.create_index("main", profile=profile)
        other.add("main", events + [{"_id": "text", "_time": "2026-12-20T11:00:00.000Z", "status": extra}])
        result = execute(Q(node), other, None, None, limit=1000)
        assert sorted(ids(result)) == sorted([e["_id"] for e in want] + ["text"])
        assert result.meta["exact"] is False and result.meta["notes"] != []


# --------------------------------------------------------------------------- nothing is cut silently


def agg(func, name=None, alias=None, arg=None):
    return ast.Agg(func, name, arg, alias or "%s_%s" % (func, name))


def instant(event):
    return fake_module._nanos(event["_time"])


def test_first_and_last_time_and_the_count_come_from_the_engine(corpus):
    """The wrong answer of the live run: `stats min(_time), max(_time), count()` over more
    events than `max_scan` returned the count of the events read and called it exact."""
    engine, events = corpus
    stages = (ast.Stats((agg("min", "_time", "first"), agg("max", "_time", "last"), count("n"))),)
    before = len(engine.calls)
    result = execute(Q(ast.MatchAll(), stages), engine, None, None, max_scan=50)
    first = min(events, key=instant)["_time"]
    last = max(events, key=instant)["_time"]
    assert result.columns == ["first", "last", "n"] and result.rows == [[first, last, len(events)]]
    assert result.meta["pushdown"] is True and result.meta["exact"] is True
    assert result.meta["partial"] is False and result.meta["more"] is False and not result.meta["notes"]
    assert result.meta["matched"] == len(events) and result.meta["engine_queries"] == 1
    assert len(engine.calls) == before + 1 and engine.calls[-1][1]["size"] == 0
    assert engine.calls[-1][1]["aggs"] == {"m0": {"min": {"field": "_time"}}, "m1": {"max": {"field": "_time"}}}
    # The panel of the overview dashboard: one request, however many events there are.
    panel = (ast.Stats((count("events"), agg("latest", None, "last_seen")), ("_type",)),
             ast.Sort((ast.SortKey("events", True),)))
    result = execute(Q(ast.MatchAll(), panel), engine, None, None, max_scan=50)
    assert result.rows == run_stages(events, panel).rows and len(result.rows) == 4
    assert result.meta["pushdown"] is True and result.meta["exact"] is True
    assert result.meta["partial"] is False and result.meta["engine_queries"] == 1
    assert all(row[2].endswith("Z") and len(row[2]) == 24 for row in result.rows)  # as the row path prints
    # Under a filter and a time range, mixed with what was pushed down before.
    mixed = (ast.Stats((agg("earliest", None, "e"), agg("latest", "_time", "l"), agg("sum", "bytes", "b"),
                        agg("dc", "eventName", "names"), count("n")), ("_type",)),)
    node = T("eventName", "=", V("GetObject"))
    start, end = 1797761100, 1797761400
    inside = [e for e in expected(events, node) if "2026-12-20T10:05:00" <= e["_time"] < "2026-12-20T10:10:00"]
    result = execute(Q(node, mixed), engine, start, end, max_scan=1)
    assert result.rows == run_stages(inside, mixed).rows and inside
    assert result.meta["pushdown"] is True and result.meta["partial"] is False
    # Nothing matches: no time.
    empty = execute(Q(T("_type", "=", V("nope")), stages), engine, None, None)
    assert empty.rows == [[None, None, 0]] == run_stages([], stages).rows and empty.meta["pushdown"] is True
    # `latest(f)` of another field is the value in the newest event: a row scan.
    other = (ast.Stats((agg("latest", "eventName", "name"), count("n"))),)
    result = execute(Q(ast.MatchAll(), other), engine, None, None)
    assert result.meta["pushdown"] is False and result.rows == run_stages(events, other).rows


def test_count_alone_is_the_engines_total_when_the_filter_is_exact(corpus):
    engine, events = corpus
    stages = (ast.Stats((count("n"),)),)
    for node in (ast.MatchAll(), T("eventName", ":", V("getobject")), ast.Exists("status"),
                 ast.Not(T("_type", "=", V("aws:cloudtrail")))):
        for cap in (0, 1, 50, 200000):
            result = execute(Q(node, stages), engine, None, None, max_scan=cap)
            assert result.rows == [[len(expected(events, node))]], (node, cap)
            assert result.meta["pushdown"] is True and result.meta["exact"] is True
            assert result.meta["partial"] is False and result.meta["more"] is False
            assert result.meta["scanned"] == 0 and result.meta["engine_queries"] <= 2
    # A filter that is checked row by row can only count what it reads, and says so.
    want = len(expected(events, INEXACT))
    whole = execute(Q(INEXACT, stages), engine, None, None)
    assert whole.rows == [[want]] and whole.meta["partial"] is False and whole.meta["exact"] is False
    short = execute(Q(INEXACT, stages), engine, None, None, max_scan=40)
    assert short.rows[0][0] < want and short.meta["scanned"] == 40
    assert short.meta["partial"] is True and short.meta["exact"] is False and short.meta["more"] is True
    assert any(note.startswith("Read the newest 40 of the ") and "the scan limit is 40" in note
               for note in short.meta["notes"])


SHAPES = [
    (),
    (ast.Head(5),),
    (ast.Stats((count("n"),)),),
    (ast.Stats((count("n"),), ("eventName",)),),
    (ast.Stats((agg("min", "_time", "first"), agg("max", "_time", "last"), count("n"))),),
    (ast.Stats((count("events"), agg("latest", None, "seen")), ("_type",)), ast.Sort((ast.SortKey("events", True),))),
    (ast.Stats((agg("sum", "bytes"), agg("avg", "latency"), agg("max", "status")), ("_type",)),),
    (ast.Stats((agg("mode", "eventName", "names"),)),),                      # never pushed down
    (ast.Stats((agg("latest", "eventName", "name"), count("n")), ("_type",)),),
    (ast.Stats((agg("sum", "mixed"),)),),                                     # text among the numbers
    (ast.Stats((count("n"),), ("eventName", "_type", "status")),),            # three groups
    (ast.Stats((agg("dc", "sourceIPAddress"),)),),
    (ast.Timechart(300, (count("n"),)),),
    (ast.Timechart(300, (agg("mode", "eventName", "names"),)),),
    (ast.Top(3, ("eventName",)),),
    (ast.Top(2, ("userIdentity.userName",), rare=True),),
    (ast.Where(ast.Binary(">", ast.Col("bytes"), ast.Lit(1000))),),
    (ast.Where(ast.Binary(">", ast.Col("bytes"), ast.Lit(1000))), ast.Stats((count("n"),), ("eventName",))),
    (ast.Sort((ast.SortKey("bytes", True), ast.SortKey("_id"))), ast.Head(3)),
    (ast.Fields(("_id", "eventName")),),
]
SHAPE_FILTERS = [ast.MatchAll(), T("eventName", ":", V("getobject")), INEXACT,
                 T("userAgent", "=", V("*cli*")), ast.Not(INEXACT), T("_type", "=", V("no-such-type"))]


@pytest.mark.parametrize("cap", [0, 1, 30, 250, 1199, 1200])
def test_a_result_that_does_not_cover_every_match_says_so(corpus, cap, monkeypatch):
    """Over many query shapes with a small scan limit: whenever fewer events were read
    than the query needed, `partial` is true, `exact` is false, `more` is true and a note
    says why. Whatever is not marked partial is the whole answer."""
    engine, events = corpus
    monkeypatch.setattr(execute_module, "MIN_PAGE", 100)
    monkeypatch.setattr(execute_module, "MAX_PAGE", 100)
    partial = whole = 0
    for node in SHAPE_FILTERS:
        for stages in SHAPES:
            for limit in (5, 100000):
                label = "filter %r\nstages %r\nlimit %d, max_scan %d" % (node, stages, limit, cap)
                got = execute(Q(node, stages), engine, None, None, limit=limit, max_scan=cap)
                full = execute(Q(node, stages), engine, None, None, limit=limit, max_scan=10 ** 9)
                meta = got.meta
                assert full.meta["partial"] is False, label
                assert not (meta["partial"] and meta["exact"]), label + "\nmeta %r" % (meta,)
                if not meta["pushdown"] and meta["scanned"] < full.meta["scanned"]:
                    assert meta["partial"] is True, label + "\nmeta %r" % (meta,)   # fewer read than needed
                if meta["partial"]:
                    partial += 1
                    assert meta["exact"] is False and meta["more"] is True, label + "\nmeta %r" % (meta,)
                    assert meta["notes"] and any(
                        ("scan limit" in note and "%s" % "{:,}".format(cap) in note) or "groups" in note
                        for note in meta["notes"]), label + "\nmeta %r" % (meta,)
                    if not meta["pushdown"]:
                        assert meta["scanned"] <= cap, label
                else:
                    whole += 1
                    assert got.events == full.events and got.rows == full.rows, label + "\nmeta %r" % (meta,)
                    assert meta["exact"] == full.meta["exact"] and meta["more"] == full.meta["more"], label
                    assert meta["matched"] == full.meta["matched"], label
    assert whole and (partial or cap >= 1200)


def test_numbers_and_nothing_else_need_no_guard_and_booleans_are_not_pushed_down():
    """Field kinds decide: a field of numbers alone is aggregated by the engine without
    looking for text first; a field that holds booleans is aggregated in memory."""
    engine = FakeEngine()
    engine.add("main", [{"_id": "e%02d" % n, "_time": "2026-12-20T10:00:%02d.000Z" % n, "_type": "t",
                         "size": n * 10, "ratio": n / 4.0, "flag": bool(n % 2), "kind": "k%d" % (n % 3),
                         "mixed": n if n % 5 else "many"} for n in range(20)])
    events = newest_first(engine.events("main"))
    stages = (ast.Stats((agg("min", "size"), agg("max", "size"), agg("sum", "ratio"), agg("avg", "size"),
                         count("n"), agg("dc", "kind")), ("kind",)),)
    before = len(engine.calls)
    result = execute(Q(ast.MatchAll(), stages), engine, None, None, max_scan=3)
    assert result.meta["pushdown"] is True and result.rows == run_stages(events, stages).rows
    assert result.meta["partial"] is False and not result.meta["notes"]
    sent = repr([body for _, body, _, _ in engine.calls[before:]])
    assert "wildcard" not in sent and "'gte': ''" not in sent      # no search for text
    alone = (ast.Stats((agg("min", "size"), agg("max", "ratio"), agg("sum", "size"), agg("avg", "ratio"))),)
    result = execute(Q(T("kind", "=", V("k1")), alone), engine, None, None, max_scan=3)
    assert result.meta["pushdown"] is True
    assert result.rows == run_stages([e for e in events if e["kind"] == "k1"], alone).rows
    # Text among the numbers is still found by the guard, and booleans are known from the kinds.
    for name, why in (("mixed", "text values"), ("flag", "booleans")):
        stage = (ast.Stats((agg("min", name), agg("max", name), count("n"))),)
        result = execute(Q(ast.MatchAll(), stage), engine, None, None)
        assert result.meta["pushdown"] is False and result.rows == run_stages(events, stage).rows, name
        assert any(why in note for note in result.meta["notes"]), result.meta["notes"]
    # An engine that cannot say what a field holds keeps the guard.
    before = len(engine.calls)
    blind = execute(Q(ast.MatchAll(), stages), NoKinds(engine), None, None)
    assert blind.meta["pushdown"] is True and blind.rows == result_rows(events, stages)
    assert "wildcard" in repr([body for _, body, _, _ in engine.calls[before:]])


def result_rows(events, stages):
    return run_stages(events, stages).rows


def test_meta_names_the_indexes_searched_and_an_empty_choice_is_explained():
    engine = FakeEngine()
    engine.add("prod-a", [{"_id": "a1", "_time": "2026-12-20T10:00:00.000Z", "x": "one"}])
    engine.add("prod-b", [{"_id": "b1", "_time": "2026-12-20T10:00:01.000Z", "x": "two"}])
    engine.add("dev", [{"_id": "d1", "_time": "2026-12-20T10:00:02.000Z", "x": "one"}])
    assert execute(Q(ast.MatchAll()), engine, None, None).meta["indexes"] == ["dev", "prod-a", "prod-b"]
    assert execute(Q(ast.MatchAll(), (), ("prod-*",)), engine, None, None).meta["indexes"] == ["prod-a", "prod-b"]
    stats = execute(Q(ast.MatchAll(), (ast.Stats((count("n"),)),), ("dev",)), engine, None, None)
    assert stats.meta["indexes"] == ["dev"] and stats.rows == [[1]]
    assert execute(Q(ast.MatchAll()), engine, None, None, allowed_indexes=["prod-b"]).meta["indexes"] == ["prod-b"]
    # A pattern that matches no index: no events, no error, and a note that says which.
    for stages in ((), (ast.Stats((count("n"),)),)):
        nothing = execute(Q(ast.MatchAll(), stages, ("no*", "none-*")), engine, None, None)
        assert nothing.meta["indexes"] == [] and nothing.meta["matched"] == 0
        assert nothing.meta["notes"] == ["no index matches _index=(no* none-*); nothing was searched"]
        assert (nothing.events == [] if not stages else nothing.rows == [[0]])
        assert nothing.meta["partial"] is False and nothing.meta["engine_queries"] == 0
    # An empty set matches nothing, without an error and without reading a single event.
    empty = execute(Q(ast.InValues("x", ())), engine, None, None)
    assert empty.events == [] and empty.meta["matched"] == 0 and empty.meta["exact"] is True
    assert execute(Q(ast.Not(ast.InValues("x", ()))), engine, None, None).meta["matched"] == 3
    table = {"none": []}
    from_table = execute(Q(ast.InSet("x", ast.LookupTable("none"))), engine, None, None, lookups=table)
    assert from_table.events == [] and from_table.meta["exact"] is True


def counted(extra=(), profile=None):
    """Forty events, thirty of them with one number in `n`, and whatever `extra` adds."""
    engine = FakeEngine()
    events = []
    for n in range(40):
        event = {"_id": "c%02d" % n, "_time": "2026-12-20T10:%02d:00.000Z" % n, "_type": "t", "g": "g%d" % (n % 3)}
        if n % 4:
            event["n"] = n * 1.5 if n % 2 else n
        events.append(event)
    for position, value in enumerate(extra):
        events.append({"_id": "x%02d" % position, "_time": "2026-12-20T11:%02d:00.000Z" % position,
                       "_type": "t", "g": "g1", "n": value})
    if profile is not None:
        engine.create_index("main", profile=profile)
    engine.add("main", events)
    return engine, newest_first(events)


COUNTS = [
    (ast.Stats((agg("count", "n", "held"), count("all")), ("g",)),),
    (ast.Stats((agg("count", "n", "held"), agg("sum", "n"), agg("max", "n"))),),
    (ast.Stats((agg("count", "n", "held"), agg("count", "g", "groups")), ("_type",)),),
    (ast.Timechart(600, (agg("count", "n", "held"),)),),
    (ast.Timechart(600, (agg("count", "n", "held"), count("all")), "g"),),
]


@pytest.mark.parametrize("profile", [None, "lean", "compact"])
def test_count_of_a_field_comes_from_the_engine_when_every_event_holds_one_number(profile):
    engine, events = counted(profile=profile)
    for stages in COUNTS:
        want = run_stages(events, stages)
        result = execute(Q(ast.MatchAll(), stages), engine, None, None, max_scan=5)
        if any(one.field == "g" for one in stages[0].aggs):   # text is counted by reading the events
            assert result.meta["pushdown"] is False and result.meta["partial"] is True, stages
            continue
        assert result.meta["pushdown"] is True and result.rows == want.rows, (stages, result.meta)
        assert result.meta["exact"] is True and result.meta["partial"] is False and not result.meta["notes"]
    part = execute(Q(T("g", "=", V("g1")), COUNTS[1]), engine, None, None, max_scan=5)
    assert part.meta["pushdown"] is True
    assert part.rows == run_stages([e for e in events if e["g"] == "g1"], COUNTS[1]).rows


ODD_COUNTS = [
    ([[1, 2]], "lists of values"),                  # the engine would count two
    ([[1, 2], ""], "not numbers"),                  # two values and none: as many as events
    ([[1, 2], {"x": 1}], "not numbers"),            # an object below the path holds no leaf at it
    ([""], "not numbers"),
    (["12"], "not numbers"),
    ([True], "booleans"),
    (["2026-12-20T10:00:00Z"], "timestamps"),
    (["x" * 300], "not numbers"),
]


@pytest.mark.parametrize("extra,why", ODD_COUNTS)
def test_count_of_a_field_is_counted_in_memory_when_the_engine_would_count_otherwise(extra, why):
    """The engine counts values and only numbers; `count(f)` is the events that hold a value."""
    engine, events = counted(extra)
    for stages in COUNTS[:2] + COUNTS[3:4]:
        result = execute(Q(ast.MatchAll(), stages), engine, None, None)
        assert result.meta["pushdown"] is False, (stages, result.meta)
        assert result.rows == run_stages(events, stages).rows, (stages, result.meta)
        assert any(why in note for note in result.meta["notes"]), result.meta["notes"]
    # With more events than may be read the result says that it is not whole.
    cut = execute(Q(ast.MatchAll(), COUNTS[0]), engine, None, None, max_scan=7)
    assert cut.meta["partial"] is True and cut.meta["exact"] is False and cut.meta["more"] is True
    assert cut.meta["scanned"] == 7 and cut.rows == run_stages(events[:7], COUNTS[0]).rows
    assert any("Read the newest 7 of %d matching events" % len(events) in note for note in cut.meta["notes"])


def test_count_of_a_field_is_not_pushed_down_when_nothing_is_known_about_the_field():
    engine, events = counted()
    blind = execute(Q(ast.MatchAll(), COUNTS[0]), NoKinds(engine), None, None)
    assert blind.meta["pushdown"] is False and blind.rows == run_stages(events, COUNTS[0]).rows
    old = FakeEngine()
    old.create_index("main")
    old.set_caps("main", old.index_caps("main")._replace(long_paths=False))
    old.add("main", events)
    result = execute(Q(ast.MatchAll(), COUNTS[0]), old, None, None)
    assert result.meta["pushdown"] is False and result.rows == run_stages(events, COUNTS[0]).rows


# --------------------------------------------------------------------------- round 5

explain = execute_module.explain
will_push_down = execute_module.will_push_down


def timed_story():
    """Events as an agent writes them (`.000Z`), and a field with other spellings of a time."""
    engine = FakeEngine()
    engine.add("main", [
        {"_id": "a", "_time": "2026-12-20T09:07:45.000Z", "_type": "t", "ts": "2026-12-20T15:30:00+05:30", "host": "h1"},
        {"_id": "b", "_time": "2026-12-20T09:07:45.500Z", "_type": "t", "ts": "2026-12-20T10:00:00.500Z", "host": "h2"},
        {"_id": "c", "_time": "2026-12-20T09:07:46.000Z", "_type": "t", "ts": "0001-01-01T00:00:00Z", "host": "h1"},
        {"_id": "d", "_time": "2026-12-20T09:09:00.000Z", "_type": "2026-12-20T09:07:45.000Z", "ts": "soon", "host": "h3"},
    ])
    return engine


SAME_INSTANT = [
    ("_time=2026-12-20T09:07:45Z", ["a"]), ("_time=2026-12-20T09:07:45.000Z", ["a"]),
    ("_time=2026-12-20T14:37:45+05:30", ["a"]), ('_time="2026-12-20t09:07:45.0z"', ["a"]),
    ("_time=2026-12-20T09:07:45.5Z", ["b"]), ("_time=2026-12-20T09:07:45.500000Z", ["b"]),
    ("_time!=2026-12-20T09:07:45.000Z", ["b", "c", "d"]),
    ("_time=2026-12-20T09:07:47Z", []), ("_time=2026-12-20", []),
    ("ts=2026-12-20T10:00:00Z", ["a"]), ("ts=2026-12-20T10:00:00.000Z", ["a"]),
    ("ts=2026-12-20T15:30:00+05:30", ["a"]), ("ts=2026-12-20T12:00:00.5+02:00", ["b"]),
    ("ts!=2026-12-20T10:00:00.000+00:00", ["b", "c", "d"]),
    ("ts=0001-01-01T00:00:00Z", ["c"]), ("ts=1754-08-30T22:43:41.128654848Z", ["c"]),
    # A field that keeps strings as written is compared as text.
    ("_type=2026-12-20T09:07:45.000Z", ["d"]), ("_type=2026-12-20T09:07:45Z", []),
]


@pytest.mark.parametrize("text,want", SAME_INSTANT, ids=[text for text, _ in SAME_INSTANT])
def test_equality_on_a_timestamp_compares_instants(text, want):
    """Any RFC 3339 spelling of an instant finds the events at that instant, on `_time` and
    on a field the engine holds as a date."""
    from trailgrep.query import parse
    engine = timed_story()
    result = execute(parse(text), engine, None, None)
    assert sorted(ids(result)) == want, result.meta
    assert result.meta["partial"] is False


def test_in_lists_compare_instants_and_time_equality_reads_one_second():
    engine = timed_story()
    listed = ast.InValues("_time", ("2026-12-20T09:07:45.000Z", "2026-12-20T14:37:46+05:30"))
    assert sorted(ids(execute(Q(listed), engine, None, None))) == ["a", "c"]
    assert sorted(ids(execute(Q(ast.Not(listed)), engine, None, None))) == ["b", "d"]
    dates = ast.InValues("ts", ("2026-12-20T15:30:00.000+05:30", "soon", "0001-01-01t00:00:00z"))
    assert sorted(ids(execute(Q(dates), engine, None, None))) == ["a", "c", "d"]
    # `_time=` asks the engine for the second of the instant, not for everything.
    one = execute(Q(T("_time", "=", V("2026-12-20T09:07:45.000Z"))), engine, None, None)
    assert ids(one) == ["a"] and one.meta["scanned"] == 2
    two = execute(Q(listed), engine, None, None)
    assert two.meta["scanned"] == 3


def test_every_time_in_a_result_is_spelled_as_the_engine_spells_it():
    """`earliest()`, `latest()`, `timechart` buckets and `time_bucket` lose the trailing
    zeros that `run_stages` prints, with the same text whether the engine aggregated or
    the rows were read."""
    from trailgrep.query import parse
    engine = timed_story()
    texts = ["* | stats earliest() as e, latest() as l",
             "* | stats latest() as l by host", "* | timechart span=1m count()",
             "* | timechart span=1m latest() as l by host"]
    for text in texts:
        pushed = execute(parse(text), engine, None, None)
        read = execute(parse("host=h* " + text[2:]), NoKinds(engine), None, None, )
        scanned = execute(parse(text.replace("* |", "*=h* |")), engine, None, None)   # row checked
        assert pushed.meta["pushdown"] is True and scanned.meta["pushdown"] is False, text
        assert pushed.rows == scanned.rows == read.rows, text
        assert ".000Z" not in repr(pushed.rows) and "Z" in repr(pushed.rows), pushed.rows
    # (`min(_time)` in memory compares text, which is not time order inside one second.)
    whole = "* | stats earliest() as e, latest() as l, min(_time) as first, max(_time) as last"
    assert execute(parse(whole), engine, None, None).rows == [[
        "2026-12-20T09:07:45Z", "2026-12-20T09:09:00Z", "2026-12-20T09:07:45Z", "2026-12-20T09:09:00Z"]]
    assert execute(parse(texts[2]), engine, None, None).rows == [
        ["2026-12-20T09:07:00Z", 3], ["2026-12-20T09:09:00Z", 1]]
    events = execute(parse("* | eval minute = time_bucket(_time, 60)"), engine, None, None).events
    assert sorted((event["_time"], event["minute"]) for event in events)[:2] == [
        ("2026-12-20T09:07:45.5Z", "2026-12-20T09:07:00Z"), ("2026-12-20T09:07:45Z", "2026-12-20T09:07:00Z")]
    table = execute(parse("* | eval minute = time_bucket(_time, 60) | stats count() by minute"), engine, None, None)
    assert [row[0] for row in table.rows] == ["2026-12-20T09:07:00Z", "2026-12-20T09:09:00Z"]


def test_the_note_for_no_index_uses_the_words_of_the_query():
    engine = timed_story()
    note = lambda *patterns, **more: execute(Q(ast.MatchAll(), (), patterns), engine, None, None, **more).meta["notes"]  # noqa: E731
    assert note("no*") == ["no index matches _index=no*; nothing was searched"]
    assert note("no*", "zeek-*") == ["no index matches _index=(no* zeek-*); nothing was searched"]
    # A caller that pins the query to index names passes what the user wrote.
    assert note("~none*", asked_indexes=("no*",)) == ["no index matches _index=no*; nothing was searched"]
    # Without that, a stand-in that is no index pattern is never shown.
    assert note("~none*") == ["no index that you may read matches the query; nothing was searched"]


def test_explain_says_what_execute_does(corpus):
    """`explain` and `will_push_down` decide with the executor's own checks: the filter,
    the kinds of value in the fields, text among numbers, lists under `count(f)`."""
    engine, events = corpus
    checked = 0
    for node in SHAPE_FILTERS:
        for stages in SHAPES + [(stage,) for stage in pushdown_stages()]:
            query = Q(node, stages)
            ran = execute(query, engine, None, None)
            said = explain(query, engine, None, None)
            assert said["pushdown"] == ran.meta["pushdown"] == will_push_down(query, engine), (node, stages, said)
            assert said["exact"] == ran.meta["exact"] and said["indexes"] == ran.meta["indexes"]
            assert said["plan"] == ("engine" if ran.meta["pushdown"] else "rows" if stages and not (
                len(stages) == 1 and isinstance(stages[0], ast.Head)) else "events")
            assert said["engine_queries"] <= ran.meta["engine_queries"]
            checked += 1
    assert checked > 60
    # `min` of a field of text: a plan exists, and the executor reads rows.
    text_min = Q(ast.MatchAll(), (ast.Stats((agg("min", "eventName"),)),))
    assert pushdown.plan_pushdown(text_min.stages[0]) is not None
    assert will_push_down(text_min, engine) is False and execute(text_min, engine, None, None).meta["pushdown"] is False
    assert any("text values" in note for note in explain(text_min, engine, None, None)["notes"])
    # Lists under count(f), and the scan limit, are part of the answer.
    lists, _ = counted([[1, 2]])
    assert will_push_down(Q(ast.MatchAll(), COUNTS[0]), lists) is False
    assert will_push_down(Q(ast.MatchAll(), COUNTS[0]), counted()[0]) is True
    assert explain(Q(ast.MatchAll()), engine, None, None)["plan"] == "events"
    assert explain(Q(ast.MatchAll(), (), ("no*",)), engine, None, None)["notes"] == [
        "no index matches _index=no*; nothing was searched"]


def pushdown_stages():
    from test_query_pushdown import COUNTS as counts, ESTIMATES, NOT_PUSHED, STATS, TIMECHARTS, TIMES, TOPS
    return STATS + TIMECHARTS + TOPS + ESTIMATES + TIMES + counts + NOT_PUSHED[:8]


def listed(extra=(), profile=None, hosts=3):
    """Sixty events: a few hosts, each seen by some users and agents; `extra` are more events."""
    engine = FakeEngine()
    events = []
    for n in range(60):
        events.append({"_id": "v%02d" % n, "_time": "2026-12-20T10:%02d:00.000Z" % n, "_type": "web",
                       "host": "h%d" % (n % hosts), "user": "u%d" % (n % 7), "agent": ["curl", "Mozilla/5.0 (X11)"][n % 2],
                       "tags": ["a", "b%d" % (n % 4)], "size": n})
    events.extend(extra)
    if profile is not None:
        engine.create_index("main", profile=profile)
    engine.add("main", events)
    return engine, newest_first(events)


VALUES = [
    (ast.Stats((agg("dc", "user", "users"), count("requests"), agg("values", "user", "who"),
                agg("values", "agent", "agents")), ("host",)),),
    (ast.Stats((agg("values", "user", "who"),)),),
    (ast.Stats((agg("values", "tags", "tags"), agg("max", "size")), ("host", "agent")),),
    (ast.Stats((agg("values", "_type", "types"), agg("values", "nosuch", "none")), ("host",)),),
    (ast.Timechart(1200, (agg("values", "user", "who"), count("n"))),),
    (ast.Stats((agg("values", "user", "who"), count("requests")), ("host",)),
     ast.Where(ast.Binary(">=", ast.Col("requests"), ast.Lit(20)))),
]


@pytest.mark.parametrize("profile", [None, "lean", "compact"])
def test_values_lists_come_from_the_engine(profile):
    """`values(f)` of a field of text is a `terms` aggregation under the group-by: the same
    lists, in the same order, as `run_stages` gives, with one request for the aggregation."""
    engine, events = listed(profile=profile)
    for stages in VALUES:
        want = run_stages(events, stages)
        result = execute(Q(ast.MatchAll(), stages), engine, None, None, max_scan=5)
        assert result.meta["pushdown"] is True, (stages, result.meta)
        assert result.columns == want.columns and result.rows == want.rows, (stages, result.rows, want.rows)
        assert result.meta["exact"] is True and result.meta["partial"] is False and not result.meta["notes"]
        assert result.meta["approximate"] is any(one.func == "dc" for one in stages[0].aggs)
    sent = [body for _, body, _, _ in engine.calls if "aggs" in body][0]
    assert sent["aggs"]["g0"]["aggs"]["v1"] == {"terms": {"field": "user", "size": 101}}


NOT_LISTED = [
    ({"size": 1}, "size", "not text"), ({"user": 7}, "user", "not text"), ({"user": True}, "user", "not text"),
    ({"user": "2026-12-20T10:00:00Z"}, "user", "not text"),
]


@pytest.mark.parametrize("fields,name,why", NOT_LISTED, ids=[why + " " + name + str(n) for n, (_, name, why) in enumerate(NOT_LISTED)])
def test_values_of_a_field_that_is_not_text_alone_are_read_from_the_events(fields, name, why):
    extra = dict({"_id": "odd", "_time": "2026-12-20T11:30:00.000Z", "_type": "web", "host": "h1"}, **fields)
    engine, events = listed([extra])
    stages = (ast.Stats((agg("values", name, "shown"), count("n")), ("host",)),)
    result = execute(Q(ast.MatchAll(), stages), engine, None, None)
    assert result.meta["pushdown"] is False and result.rows == run_stages(events, stages).rows
    assert any(why in note for note in result.meta["notes"]), result.meta["notes"]
    assert will_push_down(Q(ast.MatchAll(), stages), engine) is False
    blind = execute(Q(ast.MatchAll(), VALUES[0]), NoKinds(engine), None, None)
    assert blind.meta["pushdown"] is False and blind.rows == run_stages(events, VALUES[0]).rows


def test_a_values_list_longer_than_the_limit_says_so():
    from trailgrep.query.stages import MAX_VALUES
    many = [{"_id": "m%03d" % n, "_time": "2026-12-20T12:00:%02d.000Z" % (n % 60), "_type": "web", "host": "busy",
             "user": "w%03d" % n} for n in range(MAX_VALUES + 30)]
    engine, events = listed(many)
    stages = VALUES[0]
    result = execute(Q(ast.MatchAll(), stages), engine, None, None, max_scan=5)
    want = dict((row[0], row) for row in run_stages(events, stages).rows)
    got = dict((row[0], row) for row in result.rows)
    assert result.meta["pushdown"] is True and result.meta["approximate"] is True
    assert any("more than %d distinct values" % MAX_VALUES in note for note in result.meta["notes"])
    assert got["h0"] == want["h0"] and got["h1"] == want["h1"]          # the other groups are whole
    shown = got["busy"][result.columns.index("who")]
    assert len(shown) == MAX_VALUES and shown == sorted(shown) and set(shown) <= set("w%03d" % n for n in range(130))
    assert got["busy"][1:3] == want["busy"][1:3]


def test_a_value_too_long_for_the_engine_is_missing_from_a_values_list_and_a_note_says_so():
    """A string of 255 bytes or more is in no value column. The lists come from the engine
    all the same (reading every row for one long user agent would cost far more), marked
    approximate, with the number of events that hold such a value."""
    extra = [{"_id": "long%d" % n, "_time": "2026-12-20T11:3%d:00.000Z" % n, "_type": "web", "host": "h1",
              "user": "u1", "agent": "x" * 300} for n in range(2)]
    engine, events = listed(extra)
    stages = VALUES[0]
    result = execute(Q(ast.MatchAll(), stages), engine, None, None)
    want = run_stages(events, stages)
    assert result.meta["pushdown"] is True and result.meta["approximate"] is True
    assert result.meta["partial"] is False and result.meta["exact"] is True
    assert result.meta["notes"] == ["2 events hold a value of 255 bytes or more in user, agent; the engine "
                                    "lists no value of that length, so the values() lists do not show it."]
    agents = result.columns.index("agents")
    for got, row in zip(result.rows, want.rows):
        assert got[:agents] == row[:agents]
        assert got[agents] == [value for value in row[agents] if len(value) < 255]


# --------------------------------------------------------------------------- terms on group keys

def named(profile=None, extra=()):
    """DNS-like events: a client address and a question name, both text, one value each."""
    engine = FakeEngine()
    names = ["www.google.com", "mail.google.com", "example.com", "googleapis.example.net", "WWW.Google.COM",
             "intranet.example.org", "cdn.example.com"]
    events = []
    for n in range(210):
        events.append({"_id": "q%03d" % n, "_time": "2026-12-20T10:%02d:%02d.000Z" % (n // 60, n % 60), "_type": "dns",
                       "ip": "%s.%d" % (["203.0.113", "198.51.100", "10.20.3"][n % 3], n % 11),
                       "name": names[n % 7], "bytes": n, "user": "u%d" % (n % 4)})
    events.extend(extra)
    if profile is not None:
        engine.create_index("main", profile=profile)
    engine.add("main", events)
    return engine, newest_first(events)


COUNT_BY_IP = (ast.Stats((count("events"),), ("ip",)),)
BY_NAME = (ast.Stats((count("events"), agg("sum", "bytes"), agg("dc", "user", "users"), agg("values", "user", "who")),
                     ("name",)),)
BY_BOTH = (ast.Stats((count("events"), agg("max", "bytes")), ("ip", "name")), ast.Sort((ast.SortKey("events", True),)))
ON_KEYS = [
    (T("ip", ":", V("*203*")), COUNT_BY_IP),                       # a wildcard
    (T("ip", "=", V("203.0.113.0/24")), COUNT_BY_IP),              # a network
    (T("ip", "=", V("10.20.*")), COUNT_BY_IP),                     # a prefix
    (T("name", ":", V("google")), BY_NAME),                        # a word of the field
    (T("name", "=", V("*google*")), BY_NAME),
    (T("name", "=", V("www.goo*")), BY_NAME),
    (ast.Not(T("name", ":", V("google"))), BY_NAME),
    (ast.Or((T("name", ":", V("google")), T("name", "=", V("cdn*")))), BY_NAME),
    (ast.And((T("_type", "=", V("dns")), T("ip", ":", V("*203*")), T("user", "=", V("u1")))), COUNT_BY_IP),
    (ast.And((T("ip", "=", V("203.0.113.0/24")), T("name", ":", V("google")))), BY_BOTH),
    (ast.And((T("ip", ":", V("*.5")), T("bytes", ">=", V("100")))), BY_BOTH),
]


@pytest.mark.parametrize("profile", ["lean", "full", "compact"])
@pytest.mark.parametrize("expand", [True, False])
def test_a_term_on_a_group_key_is_asked_of_the_groups(profile, expand, monkeypatch):
    """A term the engine cannot answer per field, on a field that is a `stats ... by` key,
    is applied to the groups: the aggregation is pushed down, the answer is exact and no
    event is read. With and without the list of values that can make such a term exact."""
    if not expand:
        monkeypatch.setattr(execute_module, "MAX_EXPANSIONS", 0)
    engine, events = named(profile)
    for node, stages in ON_KEYS:
        keep = compile_predicate(node)
        want = run_stages([event for event in events if keep(event)], stages)
        result = execute(Q(node, stages), engine, None, None, max_scan=10)
        assert result.meta["pushdown"] is True, (node, result.meta)
        assert result.columns == want.columns and result.rows == want.rows, (node, result.rows[:3], want.rows[:3])
        meta = result.meta
        assert meta["exact"] is True and meta["partial"] is False and meta["more"] is False and meta["scanned"] == 0
        assert meta["matched"] == sum(1 for event in events if keep(event)) and not meta["notes"], meta
        said = explain(Q(node, stages), engine, None, None, max_scan=10)
        assert said["pushdown"] is True and said["plan"] == "engine" and said["exact"] is True, said


NOT_ON_GROUPS = [
    # (filter, stages, why the groups cannot answer it)
    (ast.Or((T("ip", "=", V("203.0.113.0/24")), T("user", "=", V("u1")))), COUNT_BY_IP),   # under `or` with an event term
    (ast.And((T("ip", "=", V("203.0.113.0/24")), T("us*", "=", V("u1")))), COUNT_BY_IP),   # the rest is not exact
    (T("name", "=", V("203.0.113.0/24")), COUNT_BY_IP),                                    # not a key
    (T("bytes", "=", V("10.0.0.0/8")), (ast.Stats((count("events"),), ("bytes",)),)),      # a key of numbers
    (T("ip", "=", V("203.0.113.0/24")), (ast.Timechart(600, (count("n"),), "ip"),)),        # not `stats`
]


@pytest.mark.parametrize("node,stages", NOT_ON_GROUPS, ids=[str(n) for n in range(len(NOT_ON_GROUPS))])
def test_a_term_that_the_groups_cannot_answer_is_checked_on_the_events(node, stages, monkeypatch):
    monkeypatch.setattr(execute_module, "MAX_EXPANSIONS", 0)     # no list of values makes it exact
    engine, events = named("lean")
    keep = compile_predicate(node)
    result = execute(Q(node, stages), engine, None, None)
    assert result.meta["pushdown"] is False and result.meta["exact"] is False
    assert result.rows == run_stages([event for event in events if keep(event)], stages).rows
    assert will_push_down(Q(node, stages), engine) is False


def test_a_key_that_holds_a_list_is_not_filtered_by_group(monkeypatch):
    """An event with two values in a key is in two groups; a filter keeps it whole. The
    count of group places then exceeds the count of events, and the events are read."""
    both = {"_id": "two", "_time": "2026-12-20T11:00:00.000Z", "_type": "dns", "ip": "203.0.113.9",
            "name": ["www.google.com", "plain.example.com"], "bytes": 1, "user": "u1"}
    monkeypatch.setattr(execute_module, "MAX_EXPANSIONS", 0)
    engine, events = named("lean", [both])
    node = T("name", ":", V("google"))
    keep = compile_predicate(node)
    want = run_stages([event for event in events if keep(event)], BY_NAME)
    assert ["plain.example.com", 1, 1, 1, ["u1"]] in want.rows       # the row a group filter would drop
    result = execute(Q(node, BY_NAME), engine, None, None)
    assert result.meta["pushdown"] is False and result.rows == want.rows
    assert will_push_down(Q(node, BY_NAME), engine) is False
    # The other key is fine on its own.
    by_ip = execute(Q(T("ip", "=", V("203.0.113.0/24")), COUNT_BY_IP), engine, None, None)
    assert by_ip.meta["pushdown"] is True and by_ip.meta["exact"] is True


def test_a_cut_list_of_groups_under_a_term_on_the_key_says_so(monkeypatch):
    monkeypatch.setattr(execute_module, "MAX_EXPANSIONS", 0)
    monkeypatch.setattr(pushdown, "GROUP_SIZE", 4)
    engine, events = named("lean")
    node = T("ip", "=", V("203.0.113.0/24"))
    keep = compile_predicate(node)
    want = run_stages([event for event in events if keep(event)], COUNT_BY_IP)
    whole = execute(Q(node, COUNT_BY_IP), engine, None, None)                # few enough events: read
    assert whole.meta["pushdown"] is False and whole.rows == want.rows and whole.meta["exact"] is False
    cut = execute(Q(node, COUNT_BY_IP), engine, None, None, max_scan=20)
    assert cut.meta["pushdown"] is True and cut.meta["partial"] is True and cut.meta["exact"] is False
    assert any("cut at 4" in note for note in cut.meta["notes"]), cut.meta["notes"]
    assert cut.rows and all(row in want.rows for row in cut.rows)


# --------------------------------------------------------------------------- stages after values()

def shaped(profile=None):
    """Sign-in-like events whose `values(eventName)` list per user holds one value (alice,
    dave), several (bob) and none (carol has no `eventName`). Each user has an hour."""
    seen = [("alice", "ConsoleLogin"), ("alice", "ConsoleLogin"), ("alice", "ConsoleLogin"),
            ("bob", "PutObject"), ("bob", "ConsoleLogin"), ("bob", "GetObject"), ("bob", "PutObject"),
            ("carol", None), ("carol", None), ("dave", "GetObject")]
    hours = {"alice": 10, "bob": 11, "carol": 12, "dave": 13}
    events = []
    for n, (user, name) in enumerate(seen):
        event = {"_id": "s%02d" % n, "_time": "2026-12-20T%02d:%02d:00.000Z" % (hours[user], n), "_type": "auth",
                 "user": user, "sourceIPAddress": "198.51.100.%d" % (n % 3)}
        if name is not None:
            event["eventName"] = name
        events.append(event)
    engine = FakeEngine()
    if profile is not None:
        engine.create_index("main", profile=profile)
    engine.add("main", events)
    return engine, newest_first(events)


#: An aggregation with `values()` that the engine answers, and what one user's list is.
LISTS = [
    "* | stats values(eventName) as names, count() as n by user",
    "* | stats count() as n, dc(sourceIPAddress) as ips, values(eventName) as names, values(sourceIPAddress) as from by user",
    "* | timechart span=1h values(eventName) as names, count() as n",
    "user=alice | stats values(eventName) as names, count() as n",       # one row, one value
    "user=bob | stats values(eventName) as names, count() as n",         # one row, several values
    "user=carol | stats values(eventName) as names, count() as n",       # one row, no value
]
#: Every stage that can follow, alone and in a chain. Several read the list itself.
AFTER = [
    "where n >= 2", "where n >= 1", "where mvcount(names) = 1", "where isnull(names)",
    'where names = "ConsoleLogin"', 'where contains(mvjoin(names, " "), "Object")',
    "sort -n", "sort names", "sort -names, n", "head 2", "head 10", "tail 2",
    "fields names", "fields names, n", "fields - n", "fields - names",
    'eval many = mvcount(names), first = mvindex(names, 0), joined = mvjoin(names, "+"), size = len(names)',
    "eval names = names", "eval n = n + 1",
    "rename names as events", "rename n as events, names as n", "dedup names",
    'where n >= 1 | sort -n | head 3 | fields names, n | rename names as events | eval many = mvcount(events)',
]


def _lists_only(result, column="names"):
    """The cells of a `values()` column: each is a list, or null when there was no value."""
    place = result.columns.index(column)
    cells = [row[place] for row in result.rows]
    assert all(cell is None or isinstance(cell, list) for cell in cells), cells
    return cells


@pytest.mark.parametrize("profile", [None, "lean", "compact"])
@pytest.mark.parametrize("stats", LISTS, ids=[text.split("|")[0].strip() + " " + text.split("|")[1].split()[0] + str(n)
                                               for n, text in enumerate(LISTS)])
def test_a_stage_after_pushed_down_values_sees_the_lists_a_row_scan_gives(profile, stats):
    """A `values()` list of one value stays a list when a stage follows the aggregation:
    the engine's answer goes on through `where`, `sort`, `head`, `fields`, `eval` and
    `rename` (and `tail`, `dedup`) with the cells a row scan has, for groups with one
    value, several and none."""
    from trailgrep.query import parse
    engine, events = shaped(profile)
    alone = execute(parse(stats), engine, None, None, max_scan=3)
    assert alone.meta["pushdown"] is True, alone.meta
    held = set("none" if cell is None else "one" if len(cell) == 1 else "several" for cell in _lists_only(alone))
    assert held == {"none", "one", "several"} if stats.startswith("*") else len(held) == 1, held
    for after in AFTER:
        query = parse(stats + " | " + after)
        keep = compile_predicate(query.filter)
        want = run_stages([event for event in events if keep(event)], query.stages)
        pushed = execute(query, engine, None, None, max_scan=3)
        assert pushed.meta["pushdown"] is True, (after, pushed.meta)
        assert pushed.columns == want.columns and pushed.rows == want.rows, (after, pushed.rows, want.rows)
        assert pushed.events is None
        read = execute(query, NoKinds(engine), None, None)
        assert read.meta["pushdown"] is False, (after, read.meta)
        assert read.columns == pushed.columns and read.rows == pushed.rows, (after, read.rows, pushed.rows)
        if "names" in pushed.columns and not after.startswith("eval names ="):
            _lists_only(pushed)    # (`eval names = names` writes the first value, on both paths)


def test_a_one_value_list_is_a_list_after_every_following_stage():
    """The report that found it: `["ConsoleLogin"]`, not `ConsoleLogin`."""
    from trailgrep.query import parse
    engine, _ = shaped()
    stats = "* | stats values(eventName) as names, count() as n by user"
    whole = [["alice", ["ConsoleLogin"], 3], ["bob", ["ConsoleLogin", "GetObject", "PutObject"], 4],
             ["carol", None, 2], ["dave", ["GetObject"], 1]]
    assert execute(parse(stats), engine, None, None).rows == whole
    shapes = {
        "where n >= 1": whole,
        "sort user": whole,
        "head 4": whole,
        "fields user, names, n": whole,
        "eval n = n": whole,
        "rename n as n2": whole,
        "where mvcount(names) = 1": [whole[0], whole[3]],
        "fields names": [[row[1]] for row in whole],
        "rename names as events": whole,
        "eval many = mvcount(names)": [row + [len(row[1] or [])] for row in whole],
    }
    for after, rows in shapes.items():
        result = execute(parse(stats + " | " + after), engine, None, None, max_scan=3)
        assert result.meta["pushdown"] is True and result.rows == rows, (after, result.rows)


def test_a_term_on_the_group_key_keeps_the_lists_for_the_stage_after(monkeypatch):
    """The same through the other way to the engine's aggregation: a term asked of the groups."""
    from trailgrep.query import parse
    monkeypatch.setattr(execute_module, "MAX_EXPANSIONS", 0)
    engine, events = shaped("lean")
    query = parse("user:*a* | stats values(eventName) as names, count() as n by user | sort -n | where n >= 1")
    keep = compile_predicate(query.filter)
    want = run_stages([event for event in events if keep(event)], query.stages)
    result = execute(query, engine, None, None, max_scan=3)
    assert result.meta["pushdown"] is True and result.meta["exact"] is True, result.meta
    assert result.rows == want.rows == [["alice", ["ConsoleLogin"], 3], ["carol", None, 2], ["dave", ["GetObject"], 1]]


def test_the_stages_after_an_engine_table_start_from_the_table_itself():
    """`_later_stages` hands each cell on as it is: a list of one, an empty string, a
    number, a column whose name is not a field path."""
    columns = ["user", "names", "n", "a b", "_all"]
    rows = [["alice", ["ConsoleLogin"], 3, "", "x"], ["bob", ["a", "b"], 4, 0, None], ["carol", None, 2, False, 1.5]]
    for stages in ((ast.Head(5),), (ast.Sort((ast.SortKey("user", False),)),),
                   (ast.Fields(tuple(columns)),), (ast.Where(ast.Binary(">=", ast.Col("n"), ast.Lit(1))),)):
        assert execute_module._later_stages(columns, rows, stages, None, None) == (columns, rows, None), stages
    renamed = execute_module._later_stages(columns, rows, (ast.Rename((("names", "events"),)),), None, None)
    assert renamed == (["user", "events", "n", "a b", "_all"], rows, None)
    assert columns == ["user", "names", "n", "a b", "_all"]                 # the engine's table is not touched
    with pytest.raises(QueryError):
        execute_module._later_stages(columns, rows, (object(),), None, None)


# --------------------------------------------------------------------------- globs narrowed through _all

def globbed(profile):
    from test_query_enginefilter import GLOB_DOCS
    engine = FakeEngine()
    engine.create_index("main", profile=profile)
    engine.add("main", GLOB_DOCS)
    return engine, [stored_event(event) for event in GLOB_DOCS]


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_a_glob_over_the_whole_value_finds_what_a_row_scan_of_a_full_index_finds(profile):
    """Infix, prefix and suffix runs, punctuation, `?`, short runs, values and tokens over
    the engine's limits, mixed case and other scripts: the events and the count on each
    profile are those of the row check over every event (and of a full index read row by
    row), and nothing is cut short."""
    from test_query_enginefilter import GLOBS
    engine, events = globbed(profile)
    rows, _ = globbed("full")
    total = ast.Stats((count("n"),))
    for name, glob in GLOBS:
        node = T(name, "=", V(glob))
        keep = compile_predicate(node)
        want = sorted(event["_id"] for event in events if keep(event))
        result = execute(Q(node), engine, None, None, limit=1000)
        assert sorted(ids(result)) == want, (name, glob, result.meta)
        assert result.meta["partial"] is False and result.meta["more"] is False
        scanned = execute(Q(node), NoKinds(rows), None, None, limit=1000)
        assert sorted(ids(scanned)) == want, (name, glob)
        counted = execute(Q(node, (total,)), engine, None, None)
        assert counted.rows == [[len(want)]] and counted.meta["partial"] is False, (name, glob, counted.meta)
        assert explain(Q(node, (total,)), engine, None, None)["exact"] is counted.meta["exact"]
    # The engine hands out the candidates only: of the 14 events with the field in a column, 9.
    result = execute(Q(T("eventName", "=", V("*AccessKey*"))), engine, None, None, limit=1000)
    assert result.meta["scanned"] == (8 if profile == "full" else 9) and result.meta["matched"] == 7
    assert result.meta["exact"] is False
    assert any("narrowed through" in note and "checked row by row" in note for note in result.meta["notes"])


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_a_narrowed_glob_on_a_field_of_text_is_answered_by_the_engine_alone(profile):
    """The values of the field among the candidates are few, so the glob becomes the values
    that satisfy it: exact, the count comes from the engine, and no row is read."""
    engine, events = shaped(None if profile == "full" else profile)
    node = T("eventName", "=", V("*Object*"))
    result = execute(Q(node), engine, None, None)
    assert sorted(ids(result)) == ["s03", "s05", "s06", "s09"]
    assert result.meta["exact"] is True and result.meta["partial"] is False and not result.meta["notes"]
    counted = execute(Q(node, (ast.Stats((count("n"),)),)), engine, None, None, max_scan=2)
    assert counted.rows == [[4]] and counted.meta["pushdown"] is True and counted.meta["exact"] is True
    said = explain(Q(node, (ast.Stats((count("n"),)),)), engine, None, None)
    assert said["plan"] == "engine" and said["exact"] is True
    by_user = execute(Q(node, (ast.Stats((count("n"),), ("user",)),)), engine, None, None, max_scan=2)
    assert by_user.rows == [["bob", 3], ["dave", 1]] and by_user.meta["pushdown"] is True
    sent = [body["query"] for _, body, _, _ in engine.calls if "aggs" in body and "values" in body["aggs"]]
    assert sent and all("*object*" in repr(query) for query in sent)       # the values of the candidates only
    assert all(("'_all'" in repr(query)) is (profile != "full") for query in sent)


def sparse(profile="lean", events=2400, every=40):
    """Events that all hold `AccessKey` somewhere, so all are candidates on an index
    without tokens per field; one in `every` has it in `eventName`. One number in the
    field keeps the engine from listing its values, so the row check decides."""
    engine = FakeEngine()
    engine.create_index("main", profile=profile)
    made = []
    for n in range(events):
        made.append({"_id": "p%04d" % n, "_time": "2026-12-20T%02d:%02d:%02d.000Z" % (n // 3600, n // 60 % 60, n % 60),
                     "_type": "aws:cloudtrail", "eventName": "CreateAccessKey" if n % every == 0 else "GetObject",
                     "note": "the AccessKey of 111122223333 was read"})
    made.append({"_id": "odd", "_time": "2026-12-19T00:00:00.000Z", "_type": "aws:cloudtrail", "eventName": 7,
                 "note": "AccessKey"})
    engine.add("main", made)
    return engine, newest_first(made)


def test_a_page_is_filled_when_the_row_check_drops_most_candidates(monkeypatch):
    """The reader goes on, page after page, until the page holds `limit` events, the
    candidates run out or the scan limit is reached; only the last of these is `partial`."""
    monkeypatch.setattr(execute_module, "MAX_PAGE", 200)
    engine, events = sparse()
    node = T("eventName", "=", V("*AccessKey*"))
    keep = compile_predicate(node)
    want = [event["_id"] for event in events if keep(event)]
    assert len(want) == 60
    before = len(engine.calls)
    page = execute(Q(node), engine, None, None, limit=50)
    assert ids(page) == want[:50]                                   # full, newest first
    assert page.meta["partial"] is False and page.meta["more"] is True and page.meta["exact"] is False
    assert page.meta["scanned"] >= 49 * 40 and len(engine.calls) - before >= 10      # many pages of candidates
    assert not any("scan limit" in note for note in page.meta["notes"])
    # More asked for than there is: every candidate is read, and that is the whole answer.
    whole = execute(Q(node), engine, None, None, limit=100)
    assert ids(whole) == want and whole.meta["partial"] is False and whole.meta["more"] is False
    assert whole.meta["scanned"] == 2401
    counted = execute(Q(node, (ast.Stats((count("n"),)),)), engine, None, None)
    assert counted.rows == [[60]] and counted.meta["partial"] is False
    # The scan limit stops the read first: a short page, and it says so.
    cut = execute(Q(node), engine, None, None, limit=50, max_scan=1000)
    assert ids(cut) == want[:25] and cut.meta["scanned"] == 1000
    assert cut.meta["partial"] is True and cut.meta["more"] is True and cut.meta["exact"] is False
    assert any("scan limit is 1,000" in note for note in cut.meta["notes"]), cut.meta["notes"]


def test_narrowing_brings_the_candidates_under_the_scan_limit():
    """Without the wildcard on `_all` every event with the field is a candidate and the
    scan limit cuts the answer; with it the candidates are the events that hold the word."""
    engine = FakeEngine()
    engine.create_index("main", profile="lean")
    made = [{"_id": "n%04d" % n, "_time": "2026-12-20T10:%02d:%02d.000Z" % (n // 60 % 60, n % 60), "_type": "aws:cloudtrail",
             "eventName": ["GetObject", "PutObject", "ListBuckets", 7][n % 4] if n % 50 else "CreateAccessKey"}
            for n in range(1500)]
    engine.add("main", made)
    node = T("eventName", "=", V("*AccessKey*"))
    result = execute(Q(node), engine, None, None, limit=100, max_scan=200)
    assert len(result.events) == 30 and result.meta["scanned"] == 30 and result.meta["partial"] is False
    counted = execute(Q(node, (ast.Stats((count("n"),)),)), engine, None, None, max_scan=200)
    assert counted.rows == [[30]] and counted.meta["partial"] is False and counted.meta["scanned"] == 30
    # A run too short to narrow with reads every event that has the field, as before.
    short = execute(Q(T("eventName", "=", V("*Ke*"))), engine, None, None, limit=100, max_scan=200)
    assert short.meta["partial"] is True and short.meta["scanned"] == 200


# --------------------------------------------------------------------------- the cheap and the narrow form

def hosted(hosts=2500, profile="lean", odd=True):
    """One event per host under one domain. `odd` adds a number in the field, which keeps
    the engine from listing its values: the row check decides."""
    engine = FakeEngine()
    engine.create_index("main", profile=profile)
    made = [{"_id": "h%04d" % n, "_time": "2026-12-20T%02d:%02d:%02d.000Z" % (n // 3600, n // 60 % 60, n % 60),
             "_type": "web", "host": "web-%04d.example.com" % n} for n in range(hosts)]
    if odd:
        made.append({"_id": "odd", "_time": "2026-12-19T00:00:00.000Z", "_type": "web", "host": 7})
    engine.add("main", made)
    return engine


def counts_of(engine, query):
    """The count requests sent for this engine query."""
    return [body for _, body, _, _ in engine.calls if body.get("size") == 0 and body.get("query") == query
            and "aggs" not in body]


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_many_candidates_without_the_piece_behind_a_star_make_the_engine_search_for_it(profile):
    """`host=*0007.example.com` over 2,500 hosts of one domain: `example com` alone brings
    every event, more than `CHEAP_CANDIDATES_MAX`, so `*0007` is sent as well and the one
    host is found without reading the others."""
    engine = hosted(profile=profile)
    node = T("host", "=", V("*0007.example.com"))
    cheap = execute_module.compile_engine_filter(node, engine.index_caps("main"), None, None, cheap=True)
    assert cheap.dropped == ("*0007",) and "*0007" not in repr(cheap.es_query)
    result = execute(Q(node), engine, None, None)
    assert ids(result) == ["h0007"] and result.meta["scanned"] == 1 and result.meta["partial"] is False
    assert len(counts_of(engine, cheap.es_query)) == 1                       # one count, of the cheap form
    read = [body for _, body, _, _ in engine.calls if body.get("size")]
    assert read and all("*0007" in repr(body["query"]) for body in read)   # the events were read with the narrow one
    where = "the tokens of host" if profile == "full" else "_all"
    assert result.meta["notes"] == [
        "a glob over the whole value: the candidates for host=*0007.example.com are narrowed through %s "
        "(example and com and *0007) and then checked row by row" % where,
        "2,500 events are candidates without *0007, more than 2,000, so the engine searches for it too"]
    counted = execute(Q(node, (ast.Stats((count("n"),)),)), engine, None, None, max_scan=50)
    assert counted.rows == [[1]] and counted.meta["partial"] is False and counted.meta["scanned"] == 1
    said = explain(Q(node), engine, None, None)
    assert said["notes"] == result.meta["notes"]                             # `explain` asks the engine too
    # A field of text alone: the values of the one candidate answer it, and nothing is read.
    text_only = hosted(profile=profile, odd=False)
    exact = execute(Q(node, (ast.Stats((count("n"),)),)), text_only, None, None, max_scan=50)
    assert exact.rows == [[1]] and exact.meta["exact"] is True and exact.meta["pushdown"] is True
    assert exact.meta["scanned"] == 0 and exact.meta["notes"] == []
    assert will_push_down(Q(node, (ast.Stats((count("n"),)),)), text_only) is True
    # At the limit the cheap form is kept: 2,000 candidates are quicker to check than the search.
    few = hosted(hosts=execute_module.CHEAP_CANDIDATES_MAX, profile=profile)
    kept = execute(Q(node), few, None, None)
    assert ids(kept) == ["h0007"] and kept.meta["scanned"] == 2000 and kept.meta["partial"] is False
    assert not any("*0007" in repr(body["query"]) for _, body, _, _ in few.calls)
    assert kept.meta["notes"][1] == ("2,000 events are candidates without *0007: few enough to check row by row, "
                                     "so the engine does not search for it")


def loaders(profile="lean"):
    engine = FakeEngine()
    engine.create_index("main", profile=profile)
    made = [{"_id": "e%04d" % n, "_time": "2026-12-20T%02d:%02d:%02d.000Z" % (n // 3600, n // 60 % 60, n % 60),
             "_type": "aws:cloudtrail",
             "errorMessage": "role svc-snowflake-loader-%02d is not allowed" % n if n % 60 == 0
             else ["Access Denied", "rate exceeded for loader", 13][n % 3]} for n in range(3000)]
    engine.add("main", made)
    return engine


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_few_candidates_keep_the_cheap_form(profile):
    """`errorMessage=*svc-snowflake-loader*`: `snowflake` and `loader*` bring 50 events,
    so `*svc`, which would cost a walk over every term, is never sent. One count more."""
    engine = loaders(profile)
    node = T("errorMessage", "=", V("*svc-snowflake-loader*"))
    cheap = execute_module.compile_engine_filter(node, engine.index_caps("main"), None, None, cheap=True)
    result = execute(Q(node), engine, None, None, limit=1000)
    assert len(result.events) == 50 and result.meta["scanned"] == 50 and result.meta["partial"] is False
    assert not any("*svc" in repr(body) for _, body, _, _ in engine.calls)
    assert len(counts_of(engine, cheap.es_query)) == 1
    where = "the tokens of errorMessage" if profile == "full" else "_all"
    assert result.meta["notes"] == [
        "a glob over the whole value: the candidates for errorMessage=*svc-snowflake-loader* are narrowed "
        "through %s (snowflake and loader*) and then checked row by row" % where,
        "50 events are candidates without *svc: few enough to check row by row, so the engine does not search for it"]
    # A glob with nothing to leave out costs no count.
    before = len(engine.calls)
    plain = execute(Q(T("errorMessage", "=", V("*snowflake*"))), engine, None, None, limit=1000)
    assert len(plain.events) == 50
    assert not [body for _, body, _, _ in engine.calls[before:] if body.get("size") == 0 and "aggs" not in body
                and "_long" not in repr(body.get("query")).replace("'_long': 'errorMessage'}}]", "")]


class NoCount(NoKinds):
    """An engine that fails the count of one query."""

    def __init__(self, engine, query):
        NoKinds.__init__(self, engine)
        self.query = query
        self.refused = 0

    def search(self, indexes, body, start=None, end=None):
        if body.get("size") == 0 and body.get("query") == self.query:
            self.refused += 1
            raise EngineError("the count failed", status=500)
        return self.engine.search(indexes, body, start, end)


def test_a_failed_count_of_the_cheap_form_uses_the_narrow_one():
    engine = loaders()
    node = T("errorMessage", "=", V("*svc-snowflake-loader*"))
    cheap = execute_module.compile_engine_filter(node, engine.index_caps("main"), None, None, cheap=True)
    failing = NoCount(engine, cheap.es_query)
    result = execute(Q(node), failing, None, None, limit=1000)
    assert failing.refused == 1 and len(result.events) == 50 and result.meta["partial"] is False
    read = [body for _, body, _, _ in engine.calls if body.get("size")]
    assert read and all("*svc" in repr(body["query"]) for body in read)
    assert result.meta["notes"][-1] == ("the engine did not count the candidates without *svc, "
                                        "so the engine searches for it too")
    assert "(snowflake and loader* and *svc)" in result.meta["notes"][0]


# --------------------------------------------------------------------------- stats by _index


PLACES = (("east", ("alice", "bob", "carol"), 70), ("north", ("bob", "dave"), 45),
          ("west", ("alice", "erin"), 50))
PER_INDEX = "grouped by _index: answered with one aggregation per index (%s)"


def spread(profile):
    """Three indexes of one profile with events and a fourth, `quiet`, without any. Returns
    the engine and the events as a read of all the indexes hands them to the stages."""
    engine = FakeEngine()
    everything, number = [], 0
    for name, users, size in PLACES:
        engine.create_index(name, profile=profile)
        batch = []
        for n in range(size):
            number += 1
            event = {"_time": "2026-12-20T10:%02d:%02dZ" % (number // 4, number % 4 * 15),
                     "_type": "app:audit", "_id": "%s-%d" % (name, n),
                     "user": users[n % len(users)], "action": ("read", "write", "delete")[n % 3],
                     "bytes": n * 10, "tenant": "a" if n % 5 else "b"}
            if n % 7 == 0:
                del event["action"]
            batch.append(event)
        engine.add(name, batch)
        everything.extend(dict(stored_event(event), _index=name) for event in batch)
    engine.create_index("quiet", profile=profile)
    return engine, everything


def both_ways(monkeypatch, engine, query, **options):
    """The query answered per index, and the same query made to read the events (the
    number of indexes is over the cap)."""
    del engine.calls[:]
    per_index = execute(query, engine, None, None, **options)
    asked = [indexes for indexes, _, _, _ in engine.calls]
    with monkeypatch.context() as patched:
        patched.setattr(execute_module, "MAX_INDEX_AGGREGATIONS", 0)
        read = execute(query, engine, None, None, **options)
    return per_index, read, asked


BY_INDEX = [
    ("by the index alone", ast.MatchAll(), ast.Stats((count(),), ("_index",))),
    ("the index first", ast.MatchAll(), ast.Stats((count(), ast.Agg("sum", "bytes", None, "total")),
                                                   ("_index", "user"))),
    ("the index last", ast.MatchAll(), ast.Stats((count(), ast.Agg("min", "bytes", None, "least")),
                                                  ("action", "_index"))),
    ("the index between", ast.MatchAll(), ast.Stats((ast.Agg("max", "bytes", None, "most"),),
                                                     ("action", "_index", "user"))),
    ("values and times", ast.MatchAll(), ast.Stats((ast.Agg("values", "action", None, "actions"),
                                                    ast.Agg("latest", None, None, "last")),
                                                   ("_index",))),
    ("a filter", T("user", "=", V("alice")), ast.Stats((count(),), ("_index",))),
    ("a filter and a key", ast.And((T("user", "=", V("bob")), T("bytes", ">=", V("200")))),
     ast.Stats((count(), ast.Agg("avg", "bytes", None, "mean")), ("_index", "action"))),
    ("a filter no index matches", T("user", "=", V("nobody")), ast.Stats((count(),), ("_index",))),
    ("a field no event holds", ast.MatchAll(), ast.Stats((ast.Agg("sum", "missing", None, "s"),),
                                                         ("_index",))),
    ("timechart", ast.MatchAll(), ast.Timechart(600, (count(),), "_index")),
    ("timechart with a filter", T("user", "=", V("alice")),
     ast.Timechart(300, (count(), ast.Agg("sum", "bytes", None, "total")), "_index")),
]


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
@pytest.mark.parametrize("case", BY_INDEX, ids=[case[0] for case in BY_INDEX])
def test_a_group_by_the_index_is_one_aggregation_per_index(monkeypatch, profile, case):
    _, node, stage = case
    engine, events = spread(profile)
    per_index, read, asked = both_ways(monkeypatch, engine, Q(node, (stage,)))
    want = run_stages(expected(newest_first(events), node), (stage,))
    assert read.meta["pushdown"] is False and (read.columns, read.rows) == (want.columns, want.rows)
    assert (per_index.columns, per_index.rows) == (want.columns, want.rows)
    assert per_index.meta["pushdown"] is True and per_index.meta["exact"] is True
    assert per_index.meta["partial"] is False and per_index.meta["approximate"] is False
    assert per_index.meta["more"] is False and per_index.meta["scanned"] == 0
    assert per_index.meta["matched"] == read.meta["matched"] == len(expected(events, node))
    assert per_index.meta["notes"] == [PER_INDEX % "4 indexes"]
    assert per_index.meta["indexes"] == ["east", "north", "quiet", "west"]
    # Each request names one index, every index is asked, and no event is read.
    assert asked and all(len(indexes) == 1 for indexes in asked)
    assert sorted(set(indexes[0] for indexes in asked)) == ["east", "north", "quiet", "west"]
    assert all(body.get("size") == 0 for _, body, _, _ in engine.calls[:len(asked)])
    assert per_index.meta["engine_queries"] >= len(asked)
    # The index without a matching event has no row.
    place = per_index.columns.index("_index")
    assert "quiet" not in [row[place] for row in per_index.rows]
    assert read.meta["notes"] == ["grouping by _index over 4 indexes, more than 0: the events "
                                  "are read and grouped in memory"]


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_the_restriction_holds_for_every_index_of_a_group_by_the_index(monkeypatch, profile):
    engine, events = spread(profile)
    only_a = T("tenant", "=", V("a"))
    seen = [event for event in events if event["tenant"] == "a"]
    for node, stage in ((ast.MatchAll(), ast.Stats((count(),), ("_index",))),
                        (T("user", "=", V("alice")), ast.Stats((count(),), ("user", "_index"))),
                        (ast.MatchAll(), ast.Timechart(600, (count(),), "_index"))):
        per_index, read, asked = both_ways(monkeypatch, engine, Q(node, (stage,)), restrict=only_a)
        want = run_stages(expected(newest_first(seen), node), (stage,))
        assert (per_index.columns, per_index.rows) == (want.columns, want.rows) == \
            (read.columns, read.rows)
        assert per_index.meta["pushdown"] is True and per_index.meta["exact"] is True
        assert per_index.meta["matched"] == len(expected(seen, node))
        # Every request of every index carries the restriction.
        assert asked and all("tenant" in repr(body["query"]) for _, body, _, _ in
                             engine.calls[:len(asked)])
    everyone = execute(Q(ast.MatchAll(), (ast.Stats((count(),), ("_index",)),)), engine, None, None)
    limited = execute(Q(ast.MatchAll(), (ast.Stats((count(),), ("_index",)),)), engine, None, None,
                      restrict=only_a)
    assert everyone.rows == [["east", 70], ["north", 45], ["west", 50]]
    assert limited.rows == [["east", 56], ["north", 36], ["west", 40]]


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_a_group_by_the_index_reads_only_the_indexes_the_caller_may_read(profile):
    engine, _ = spread(profile)
    stage = ast.Stats((count(),), ("_index",))
    del engine.calls[:]
    scoped = execute(Q(ast.MatchAll(), (stage,)), engine, None, None,
                     allowed_indexes=["east", "west"], restrict=T("tenant", "=", V("a")))
    assert scoped.rows == [["east", 56], ["west", 40]] and scoped.meta["pushdown"] is True
    assert scoped.meta["indexes"] == ["east", "west"]
    assert scoped.meta["notes"] == [PER_INDEX % "2 indexes"]
    assert sorted(set(tuple(indexes) for indexes, _, _, _ in engine.calls)) == [("east",), ("west",)]
    # The index patterns of the query choose among them, and one index is one aggregation.
    one = execute(Q(ast.MatchAll(), (stage,), ("n*", "east")), engine, None, None)
    assert one.rows == [["east", 70], ["north", 45]] and one.meta["notes"] == [PER_INDEX % "2 indexes"]
    alone = execute(Q(ast.MatchAll(), (stage,), ("west",)), engine, None, None)
    assert alone.rows == [["west", 50]] and alone.meta["notes"] == [PER_INDEX % "1 index"]
    with pytest.raises(QueryError):
        execute(Q(ast.MatchAll(), (stage,), ("north",)), engine, None, None,
                allowed_indexes=["east", "west"])


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_the_stages_after_a_group_by_the_index_run_on_its_rows(monkeypatch, profile):
    engine, events = spread(profile)
    stats = ast.Stats((count(), ast.Agg("values", "action", None, "actions")), ("_index", "user"))
    for rest in ((ast.Sort((ast.SortKey("count", True), ast.SortKey("_index"))), ast.Head(3)),
                 (ast.Sort((ast.SortKey("_index", True),)),),
                 (ast.Head(2),)):
        stages = (stats,) + rest
        per_index, read, _ = both_ways(monkeypatch, engine, Q(ast.MatchAll(), stages))
        want = run_stages(newest_first(events), stages)
        assert (per_index.columns, per_index.rows) == (want.columns, want.rows) == \
            (read.columns, read.rows)
        assert per_index.meta["pushdown"] is True and read.meta["pushdown"] is False


def test_explain_says_how_a_group_by_the_index_runs(monkeypatch):
    engine, _ = spread("lean")
    for stage in (ast.Stats((count(),), ("_index", "user")), ast.Timechart(600, (count(),), "_index")):
        query = Q(T("user", "=", V("alice")), (stage,))
        told = explain(query, engine, None, None)
        assert told["plan"] == "engine" and told["pushdown"] is True and told["exact"] is True
        assert told["notes"] == execute(query, engine, None, None).meta["notes"]
        assert will_push_down(query, engine) is True
        with monkeypatch.context() as patched:
            patched.setattr(execute_module, "MAX_INDEX_AGGREGATIONS", 3)
            assert explain(query, engine, None, None)["plan"] == "rows"
            assert will_push_down(query, engine) is False
            assert execute(query, engine, None, None).meta["pushdown"] is False


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_a_group_by_the_index_that_one_index_cannot_aggregate_reads_the_events(profile):
    engine, events = spread(profile)
    # A filter the engine cannot answer exactly: every stage behind it reads rows today.
    node = T("us*", ":", V("alice"))
    stage = ast.Stats((count(),), ("_index",))
    result = execute(Q(node, (stage,)), engine, None, None)
    assert result.rows == run_stages(expected(newest_first(events), node), (stage,)).rows
    assert result.rows == [["east", 24], ["west", 25]]
    assert result.meta["pushdown"] is False and result.meta["scanned"] > 0
    assert not any("one aggregation per index" in note for note in result.meta["notes"])
    assert explain(Q(node, (stage,)), engine, None, None)["plan"] == "rows"
    # One index whose field holds something the engine groups in another form: all are read.
    engine.add("north", [{"_time": "2026-12-20T11:30:00Z", "_type": "app:audit", "_id": "odd",
                          "user": "2026-12-20T11:29:00+01:00", "tenant": "a"}])
    stage = ast.Stats((count(),), ("_index", "user"))
    mixed = execute(Q(ast.MatchAll(), (stage,)), engine, None, None)
    assert mixed.meta["pushdown"] is False and ["north", "2026-12-20T10:29:00Z", 1] in mixed.rows
    assert mixed.meta["notes"] == ["user holds timestamps, which the engine groups by instant; "
                                   "aggregated in memory"]
    # `top` weighs the groups of all indexes against each other: it reads the events.
    top = execute(Q(ast.MatchAll(), (ast.Top(2, ("_index",)),)), engine, None, None)
    assert top.meta["pushdown"] is False and [row[0] for row in top.rows] == ["east", "west"]


def test_the_flags_of_a_group_by_the_index_are_those_of_its_parts():
    engine, _ = spread("lean")
    # One event of one index holds a value too long for a values() list: that part is
    # approximate, and so is the whole.
    engine.add("west", [{"_time": "2026-12-20T11:40:00Z", "_type": "app:audit", "_id": "long",
                         "user": "erin", "action": "x" * 300, "tenant": "a"}])
    stage = ast.Stats((ast.Agg("values", "action", None, "actions"), count()), ("_index",))
    result = execute(Q(ast.MatchAll(), (stage,)), engine, None, None)
    assert result.meta["pushdown"] is True and result.meta["approximate"] is True
    assert result.meta["matched"] == 166 and [row[0] for row in result.rows] == ["east", "north", "west"]
    assert len(result.meta["notes"]) == 2 and "255 bytes or more in action" in result.meta["notes"][0]
    assert result.meta["notes"][1] == PER_INDEX % "4 indexes"
    plain = execute(Q(ast.MatchAll(), (ast.Stats((count(),), ("_index",)),)), engine, None, None)
    assert plain.meta["approximate"] is False and plain.rows[-1] == ["west", 51]
    # The requests and the time spent on them are those of all the indexes together.
    del engine.calls[:]
    del engine.kind_calls[:]
    counted = execute(Q(ast.MatchAll(), (ast.Stats((count(),), ("user", "_index")),)), engine, None, None)
    assert counted.meta["engine_queries"] == len(engine.calls) + len(engine.kind_calls) >= 8


@pytest.mark.parametrize("limit", [1, 7, 100])
def test_exact_small_page_does_not_materialize_a_thousand_events(limit):
    engine = FakeEngine()
    engine.add("main", [{"_id": str(i), "_time": "2026-12-20T10:00:00Z"}
                        for i in range(1200)])
    result = execute(Q(ast.MatchAll()), engine, None, None, limit=limit)
    assert len(set(ids(result))) == limit
    assert result.meta["matched"] == 1200
    assert result.meta["more"] and result.meta["exact"] and not result.meta["partial"]
    assert [body["size"] for _, body, _, _ in engine.calls if "sort" in body] == [limit + 1]


def test_page_sizing_keeps_the_verification_and_full_scan_budgets():
    assert execute_module._page_size(1, 0, True) == execute_module.MIN_PAGE
    assert execute_module._page_size(None, 0, False) == execute_module.MAX_PAGE
    assert execute_module._page_size(50000, 0, False) == execute_module.MAX_PAGE
