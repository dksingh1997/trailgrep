"""Aggregation pushdown: for every supported shape, `Pushdown.read` over the fake engine's
response must equal `run_stages` over the same events."""

import pytest

from trailgrep.engine import PROFILES
from trailgrep.engine.fake import FakeEngine
from trailgrep.query import ast, pushdown
from trailgrep.query.pushdown import PERCENTILE_DIGITS, Pushdown, plan_pushdown

run_stages = pytest.importorskip("trailgrep.query.stages").run_stages

from test_query_enginefilter import make_corpus  # noqa: E402

A = ast.Agg


def agg(func, name=None, arg=None, alias=None, **more):
    alias = alias or ("count" if func == "count" and name is None else "%s_%s" % (func, name))
    return A(func, name, arg, alias, **more)


@pytest.fixture(scope="module")
def corpus():
    events = make_corpus(1500)
    fake = FakeEngine()
    fake.add("corpus", events)
    newest_first = sorted(events, key=lambda event: event["_time"], reverse=True)
    return fake, newest_first


def engine_table(fake, stage, query=None):
    plan = plan_pushdown(stage)
    assert isinstance(plan, Pushdown), "no plan for %r" % (stage,)
    body = {"query": query or {"match_all": {}}, "size": 0, "track_total_hits": True}
    if plan.aggs:
        body["aggs"] = plan.aggs
    return plan, plan.read(fake.search(["corpus"], body))


def close(left, right, rel=1e-9):
    """Equal, floats to `rel`. An estimate (`rel` above 1e-9: a percentile is rounded to
    `PERCENTILE_DIGITS` significant digits) is compared as a number whatever its type."""
    def number(value):
        return isinstance(value, (int, float)) and not isinstance(value, bool)

    if isinstance(left, float) or isinstance(right, float) or (rel > 1e-9 and number(left) and number(right)):
        return left is not None and right is not None and left == pytest.approx(right, rel=rel)
    return left == right and type(left) is type(right)


def assert_same(fake, events, stage, rel=1e-9):
    plan, (columns, rows, approximate) = engine_table(fake, stage)
    expected = run_stages(events, [stage])
    assert columns == expected.columns
    assert len(rows) == len(expected.rows), "row count differs for %r" % (stage,)
    for got, want in zip(rows, expected.rows):
        assert len(got) == len(want) and all(close(a, b, rel) for a, b in zip(got, want)), \
            "stage %r\nengine row %r\nmemory row %r" % (stage, got, want)
    return plan, rows, approximate


STATS = [
    ast.Stats((agg("count"),)),
    ast.Stats((agg("count", alias="n"),), ("eventName",)),
    ast.Stats((agg("count"), agg("sum", "bytes"), agg("avg", "bytes"), agg("min", "bytes"),
               agg("max", "bytes")), ("eventName",)),
    ast.Stats((agg("sum", "bytes"), agg("max", "bytes"), agg("min", "delta"), agg("avg", "delta"))),
    ast.Stats((agg("sum", "latency"), agg("avg", "latency"), agg("min", "latency")), ("_type",)),
    ast.Stats((agg("count"), agg("sum", "requestParameters.maxResults")),
              ("eventName", "userIdentity.userName")),
    ast.Stats((agg("count"),), ("readOnly",)),          # boolean group values
    ast.Stats((agg("count"),), ("status",)),            # numbers; events without it are left out
    ast.Stats((agg("count"),), ("latency",)),           # float group values
    ast.Stats((agg("count"),), ("tags",)),              # several leaves: once in each
    ast.Stats((agg("count"),), ("resources.type",)),    # repeated leaves in one event count once
    ast.Stats((agg("count"),), ("tags", "resources.type")),
    ast.Stats((agg("count"), agg("sum", "bytes")), ("labels.env",)),
    ast.Stats((agg("mean", "bytes", alias="m"),)),
]


@pytest.mark.parametrize("stage", STATS, ids=lambda stage: repr(stage)[:70])
def test_stats_equals_run_stages(corpus, stage):
    fake, events = corpus
    plan, rows, approximate = assert_same(fake, events, stage)
    assert approximate is False and rows


def test_stats_value_types(corpus):
    fake, events = corpus
    plan, (columns, rows, _) = engine_table(fake, ast.Stats(
        (agg("count"), agg("sum", "bytes"), agg("avg", "bytes"), agg("max", "bytes"),
         agg("sum", "latency"))))
    count, total, mean, biggest, latency = rows[0]
    assert type(count) is int and type(total) is int and type(biggest) is int
    assert type(mean) is float and type(latency) is float


ESTIMATES = [
    ast.Stats((agg("dc", "sourceIPAddress"),)),
    ast.Stats((agg("dc", "userIdentity.userName"), agg("count")), ("_type",)),
    ast.Stats((agg("dc", "_type"),), ("eventName",)),
    ast.Stats((agg("percentile", "bytes", 95.0, "p95_bytes"), agg("percentile", "bytes", 50.0, "p50_bytes"),
               agg("percentile", "latency", 99.0, "p99_latency"))),
    ast.Stats((agg("p90", "bytes", alias="p"), agg("median", "latency", alias="m")), ("eventName",)),
    ast.Stats((agg("countdistinct", "eventName", alias="names"),)),
]


@pytest.mark.parametrize("stage", ESTIMATES, ids=lambda stage: repr(stage)[:70])
def test_distinct_counts_and_percentiles_are_marked_approximate(corpus, stage):
    fake, events = corpus
    # The fake computes them exactly; a percentile is then rounded to four digits.
    plan, rows, approximate = assert_same(fake, events, stage, rel=10 ** (1 - PERCENTILE_DIGITS))
    assert approximate is True


def test_a_percentile_is_rounded_to_a_stable_number_of_digits():
    """The engine's percentile is an estimate (`1.9936617014173448` was measured for a
    median of 2): four significant digits are shown, whole numbers as integers."""
    plan = plan_pushdown(ast.Stats((agg("p95", "bytes", alias="p"), agg("median", "latency", alias="m"))))
    slot = next(iter(plan.aggs))
    values = {"95.0": 1.9936617014173448, "50.0": 1048576.0}
    response = {"hits": {"total": {"value": 9}}, "aggregations": dict(
        (name, {"values": values}) for name in plan.aggs)}
    assert slot and plan.read(response) == (["p", "m"], [[1.994, 1049000]], True)
    for raw, shown in ((0.0, 0), (20.0, 20), (-0.000123456, -0.0001235), (99999.0, 100000), (None, None),
                       (12.345, 12.35), (512, 512)):
        response["aggregations"] = dict((name, {"values": {"95.0": raw, "50.0": raw}}) for name in plan.aggs)
        got = plan.read(response)[1][0][0]
        assert got == shown and type(got) is type(shown), raw


TIMECHARTS = [
    ast.Timechart(60, (agg("count"),)),
    ast.Timechart(300, (agg("count"), agg("sum", "bytes"), agg("avg", "latency")), "eventName"),
    ast.Timechart(3600, (agg("max", "bytes"),), "_type"),
    ast.Timechart(0.5, (agg("count"),)),
    ast.Timechart(90, (agg("count"),), "tags"),
]


@pytest.mark.parametrize("stage", TIMECHARTS, ids=lambda stage: repr(stage)[:70])
def test_timechart_equals_run_stages(corpus, stage):
    fake, events = corpus
    plan, rows, approximate = assert_same(fake, events, stage)
    assert approximate is False and rows
    assert rows[0][0].endswith("Z") and len(rows[0][0]) == 20


def test_timechart_request_shape():
    plan = plan_pushdown(ast.Timechart(300, (agg("count"), agg("sum", "bytes")), "eventName"))
    assert plan.aggs == {"t": {
        "date_histogram": {"field": "_time", "fixed_interval": "300s"},
        "aggs": {"g0": {"terms": {"field": "eventName", "size": 10000},
                        "aggs": {"s0": {"stats": {"field": "bytes"}}}}}}}
    assert plan_pushdown(ast.Timechart(0.25, (agg("count"),))).aggs == {
        "t": {"date_histogram": {"field": "_time", "fixed_interval": "250ms"}}}
    assert plan.columns == ["_time", "eventName", "count", "sum_bytes"]


TOPS = [
    ast.Top(5, ("eventName",)),
    ast.Top(10, ("userIdentity.userName",)),
    ast.Top(3, ("eventName", "userIdentity.userName")),
    ast.Top(1000, ("status",)),
    ast.Top(4, ("tags",)),
    ast.Top(3, ("eventName",), rare=True),
    ast.Top(5, ("eventName", "_type"), rare=True),
    ast.Top(0, ("eventName",)),
]


@pytest.mark.parametrize("stage", TOPS, ids=lambda stage: repr(stage)[:70])
def test_top_and_rare_equal_run_stages(corpus, stage):
    fake, events = corpus
    plan, rows, approximate = assert_same(fake, events, stage)
    assert approximate is False
    assert plan.must_be_complete is stage.rare


def test_stats_request_shape():
    plan = plan_pushdown(ast.Stats(
        (agg("count"), agg("sum", "bytes"), agg("max", "bytes"), agg("dc", "user"),
         agg("percentile", "bytes", 95.0, "p95"), agg("percentile", "bytes", 50.0, "p50")),
        ("a", "b")))
    assert plan.aggs == {"g0": {"terms": {"field": "a", "size": 1000}, "aggs": {
        "g1": {"terms": {"field": "b", "size": 1000}, "aggs": {
            "s0": {"stats": {"field": "bytes"}},
            "c1": {"cardinality": {"field": "user"}},
            "p2": {"percentiles": {"field": "bytes", "percents": [95.0, 50.0]}}}}}}}
    assert plan.columns == ["a", "b", "count", "sum_bytes", "max_bytes", "dc_user", "p95", "p50"]
    assert plan_pushdown(ast.Stats((agg("count"),))).aggs == {}


NOT_PUSHED = [
    ast.Stats((agg("values", "user*"),)), ast.Stats((agg("values", "_id"),)),
    ast.Stats((agg("first", "eventName"),)),
    ast.Stats((agg("stdev", "bytes"),)),
    ast.Stats((agg("mode", "eventName"),)),
    ast.Stats((agg("earliest", "eventName"),)),                                # of another field
    ast.Stats((agg("last", "bytes"),)),
    ast.Stats((agg("min", "_ingest_time"),)),                                  # kept to the second
    ast.Stats((agg("sum", "_time"),)), ast.Stats((agg("dc", "_time"),)),
    ast.Stats((A("latest", None, None, "l", expr=ast.Col("bytes")),)),
    ast.Stats((A("sum", None, None, "sum_expr", expr=ast.Col("bytes")),)),     # an expression
    ast.Stats((A("dc", "a", None, "dc_a", extra_fields=("b",)),)),             # combinations
    ast.Stats((agg("count"),), ("a", "b", "c")),                               # three groups
    ast.Stats((agg("count"),), ("_time",)),
    ast.Stats((agg("count"),), ("user*",)),
    ast.Stats((agg("sum", "_type"),)),
    ast.Stats((agg("percentile", "bytes", 150.0),)),
    ast.Stats((agg("count"), agg("count", alias="count")),),                   # duplicate column
    ast.Timechart(60, (agg("mode", "eventName"),)),
    ast.Timechart(0, (agg("count"),)),
    ast.Timechart(0.0001, (agg("count"),)),
    ast.Timechart(60, (agg("count"),), "_id"),
    ast.Top(5, ("a", "b", "c")),
    ast.Top(5, ("_time",)),
    ast.Top(5, ()),
    ast.Head(5),
    ast.Where(ast.Lit(True)),
    ast.Sort((ast.SortKey("a"),)),
]


@pytest.mark.parametrize("stage", NOT_PUSHED, ids=lambda stage: repr(stage)[:70])
def test_shapes_that_are_not_pushed_down(stage):
    assert plan_pushdown(stage) is None


def test_empty_results_match_run_stages(corpus):
    fake, events = corpus
    nothing = {"term": {"_type": "no-such-type"}}
    for stage in (ast.Stats((agg("count"), agg("sum", "bytes"), agg("avg", "bytes"), agg("dc", "eventName"),
                             agg("percentile", "bytes", 50.0, "p50"))),
                  ast.Stats((agg("count"),), ("eventName",)),
                  ast.Timechart(60, (agg("count"),), "eventName"),
                  ast.Top(5, ("eventName",))):
        plan, (columns, rows, _) = engine_table(fake, stage, nothing)
        expected = run_stages([], [stage])
        assert (columns, rows) == (expected.columns, expected.rows)
    assert engine_table(fake, ast.Stats((agg("count"), agg("sum", "bytes"))), nothing)[1][1] == [[0, None]]


def test_cut_off_bucket_lists_are_approximate(corpus, monkeypatch):
    fake, events = corpus
    monkeypatch.setattr(pushdown, "GROUP_SIZE", 3)
    monkeypatch.setattr(pushdown, "NESTED_GROUP_SIZE", 3)
    stage = ast.Stats((agg("count"),), ("eventName",))
    plan, (columns, rows, approximate) = engine_table(fake, stage)
    assert approximate is True and len(rows) == 3
    complete = dict((row[0], row[1]) for row in run_stages(events, [stage]).rows)
    assert all(complete[name] == count for name, count in rows)  # the groups it has are right
    assert engine_table(fake, ast.Timechart(3600, (agg("count"),), "eventName"))[1][2] is True
    assert engine_table(fake, ast.Stats((agg("count"),), ("_type", "eventName")))[1][2] is True
    # top: the list is cut off, but the total still counts what was left out.
    stage = ast.Top(2, ("eventName",))
    plan, (columns, rows, approximate) = engine_table(fake, stage)
    assert approximate is True and rows == run_stages(events, [stage]).rows
    # rare cannot be answered from a cut-off list at all.
    plan, (columns, rows, approximate) = engine_table(fake, ast.Top(2, ("userIdentity.userName",), rare=True))
    assert approximate is True and plan.must_be_complete is True


def test_guards_find_text_in_numeric_fields(corpus):
    """`run_stages` adds up numeric text such as "200"; the engine does not. The guard
    query finds those events so that the executor can scan instead."""
    fake, events = corpus
    stage = ast.Stats((agg("sum", "mixed"), agg("avg", "bytes")))
    plan = plan_pushdown(stage)
    assert plan.guards == [{"wildcard": {"mixed": {"value": "*"}}}, {"wildcard": {"bytes": {"value": "*"}}},
                           {"term": {"_long": "mixed"}}, {"term": {"_long": "bytes"}}]
    hits = [fake.search(["corpus"], {"query": guard, "size": 0})["hits"]["total"]["value"]
            for guard in plan.guards]
    assert hits[0] == sum(1 for event in events if isinstance(event.get("mixed"), str)) > 0
    assert hits[1:] == [0, 0, 0]
    old_index = PROFILES["full"]._replace(long_paths=False)   # made before `_long` existed
    assert plan_pushdown(stage, old_index).guards == plan.guards[:2]
    assert plan_pushdown(stage, PROFILES["lean"]).guards[:2] == [
        {"range": {"mixed": {"gte": ""}}}, {"range": {"bytes": {"gte": ""}}}]
    columns, rows, _ = plan.read(fake.search(["corpus"], {"query": {"match_all": {}}, "size": 0,
                                                           "aggs": plan.aggs}))
    assert rows[0][0] != run_stages(events, [stage]).rows[0][0]  # why the guard exists
    assert plan_pushdown(ast.Stats((agg("count"), agg("dc", "mixed")))).guards == []
    # Group-by fields: a value of 255 bytes or more is in no bucket; the executor counts them.
    assert plan_pushdown(ast.Stats((agg("count"),), ("eventName", "_type"))).long_fields == ["eventName"]
    assert plan_pushdown(ast.Timechart(60, (agg("count"),), "tags")).long_fields == ["tags"]
    assert plan_pushdown(ast.Top(5, ("eventName", "userAgent"))).long_fields == ["eventName", "userAgent"]
    assert plan_pushdown(ast.Stats((agg("count"),), ("eventName",)), old_index).long_fields == []
    assert plan.long_fields == []


def test_read_accepts_what_quickwit_may_return():
    """Float keys for whole numbers, 0/1 keys for booleans, percentile keys as "95.0"."""
    plan = plan_pushdown(ast.Stats((agg("count"), agg("percentile", "ms", 95.0, "p95"), agg("dc", "u")),
                                   ("status",)))
    response = {"hits": {"total": {"value": 9}}, "aggregations": {"g0": {
        "sum_other_doc_count": 0,
        "buckets": [
            {"key": 500.0, "doc_count": 2, "p0": {"values": {"95.0": 7.25}}, "c1": {"value": 2.0}},
            {"key": 200.0, "doc_count": 6, "p0": {"values": {"95": 3.0}}, "c1": {"value": 3.9999}},
            {"key": 1.0, "key_as_string": "true", "doc_count": 1, "p0": {"values": {"95.0": None}},
             "c1": {"value": None}},
        ]}}}
    columns, rows, approximate = plan.read(response)
    assert columns == ["status", "count", "p95", "dc_u"]
    assert rows == [[200, 6, 3, 4], [500, 2, 7.25, 2], [True, 1, None, 0]]
    assert type(rows[0][0]) is int and approximate is True


def test_a_plan_names_the_fields_it_groups_by_and_reads_as_numbers():
    """The executor asks the engine for the kinds of these fields: a timestamp among their
    values is grouped by instant and is not text for the guards, so it aggregates in memory."""
    stats = plan_pushdown(ast.Stats((agg("count"), agg("sum", "bytes"), agg("max", "latency"), agg("dc", "u")),
                                    ("eventName", "userIdentity.userName")))
    assert stats.group_fields == ["eventName", "userIdentity.userName"]
    assert plan_pushdown(ast.Stats((agg("count"),), ("_type", "eventName"))).group_fields == ["eventName"]
    assert stats.numeric_fields == ["bytes", "latency"]
    chart = plan_pushdown(ast.Timechart(60, (agg("avg", "bytes"),), "tags"))
    assert chart.group_fields == ["tags"] and chart.numeric_fields == ["bytes"]
    assert plan_pushdown(ast.Timechart(60, (agg("count"),), None)).group_fields == []
    top = plan_pushdown(ast.Top(5, ("eventName", "_type")))
    assert top.group_fields == ["eventName"] and top.numeric_fields == []
    plain = plan_pushdown(ast.Stats((agg("count"),)))
    assert plain.group_fields == [] and plain.numeric_fields == []
    # The same names whatever the profile, with or without `_long`.
    for caps in (PROFILES["lean"], PROFILES["compact"], PROFILES["full"]._replace(long_paths=False)):
        other = plan_pushdown(ast.Stats((agg("sum", "bytes"),), ("eventName",)), caps)
        assert other.group_fields == ["eventName"] and other.numeric_fields == ["bytes"]


# --------------------------------------------------------------------------- time aggregates

TIMES = [
    ast.Stats((agg("min", "_time", alias="first"), agg("max", "_time", alias="last"), agg("count", alias="n"))),
    ast.Stats((agg("earliest", alias="e"), agg("latest", alias="l"))),
    ast.Stats((agg("count", alias="events"), agg("latest", alias="last_seen")), ("_type",)),
    ast.Stats((agg("earliest", "_time", alias="e"), agg("latest", "_time", alias="l"),
               agg("first", "_time", alias="f"), agg("last", "_time", alias="t")), ("eventName",)),
    ast.Stats((agg("max", "_time", alias="last"), agg("sum", "bytes"), agg("dc", "eventName")),
              ("_type", "userIdentity.type")),
    ast.Timechart(300, (agg("latest", alias="l"), agg("min", "_time", alias="first"), agg("count"))),
    ast.Timechart(600, (agg("earliest", alias="e"),), "_type"),
]


@pytest.mark.parametrize("stage", TIMES, ids=lambda stage: repr(stage)[:70])
def test_time_aggregates_equal_run_stages(corpus, stage):
    """`earliest()`, `latest()` and `min`/`max`/`earliest`/`latest`/`first`/`last` of `_time`
    are the engine's `min` and `max` of `_time`, printed as the row path prints them. The
    row path reads the events as the engine hands them back."""
    from trailgrep.engine.fake import stored_event
    fake, events = corpus
    stored = [stored_event(event) for event in events]
    plan, (columns, rows, approximate) = engine_table(fake, stage)
    want = run_stages(stored, [stage])
    assert columns == want.columns
    assert len(rows) == len(want.rows)
    for got, row in zip(rows, want.rows):
        assert len(got) == len(row) and all(close(a, b) for a, b in zip(got, row)), (got, row)
    assert plan.guards == [guard for guard in plan.guards if "_time" not in repr(guard)]
    assert set(kind for body in _leaf_aggs(plan.aggs) for kind in body) <= set(
        ["min", "max", "stats", "cardinality"])


def _leaf_aggs(aggs):
    for body in aggs.values():
        inner = body.get("aggs")
        if inner:
            for leaf in _leaf_aggs(inner):
                yield leaf
        else:
            yield dict((kind, spec) for kind, spec in body.items() if kind != "aggs")


def test_time_aggregates_read_nanoseconds_as_the_engine_gives_them():
    """Measured on Quickwit 0.9.3: `{"min": {"field": "_time"}}` answers 1.33190100551e+18,
    nanoseconds since the epoch as a float."""
    stage = ast.Stats((agg("min", "_time", alias="first"), agg("earliest", alias="e"),
                       agg("max", "_time", alias="last"), agg("latest", alias="l"), agg("count", alias="n")))
    plan = plan_pushdown(stage)
    assert plan.aggs == {"m0": {"min": {"field": "_time"}}, "m1": {"max": {"field": "_time"}}}
    assert plan.guards == [] and plan.numeric_fields == [] and plan.group_fields == []
    response = {"hits": {"total": {"value": 427935}}, "aggregations": {
        "m0": {"value": 1.33190100551e+18}, "m1": {"value": 1.331931521e+18}}}
    assert plan.read(response) == (["first", "e", "last", "l", "n"], [[
        "2012-03-16T12:30:05.51Z", "2012-03-16T12:30:05.51Z",
        "2012-03-16T20:58:41Z", "2012-03-16T20:58:41Z", 427935]], False)
    # A float cannot hold every nanosecond; the millisecond comes back whole.
    for millis in (1797760801390, 1797760801001, 1797760800999, 4102444800123, -86399001):
        response["aggregations"]["m0"] = {"value": float(millis * 1000000)}
        assert plan.read(response)[1][0][1].endswith(("%03d" % (millis % 1000)).rstrip("0") + "Z")
    # No event: no value.
    response = {"hits": {"total": {"value": 0}}, "aggregations": {"m0": {"value": None}, "m1": {"value": None}}}
    assert plan.read(response)[1] == [[None, None, None, None, 0]]
    under = plan_pushdown(ast.Stats((agg("count", alias="events"), agg("latest", alias="last_seen")), ("_type",)))
    assert under.aggs == {"g0": {"terms": {"field": "_type", "size": 10000},
                                 "aggs": {"m0": {"max": {"field": "_time"}}}}}
    assert under.group_limit == 10000 and plan.group_limit is None


def test_count_of_a_field_is_planned_and_names_the_field_to_check():
    """`count(f)` reads the number of values from the engine. The plan names the field, so
    that the executor can make sure the number of values is the number of events."""
    from trailgrep.engine import PROFILES
    stage = ast.Stats((agg("count", "bytes", alias="held"), agg("sum", "bytes"), agg("count")), ("eventName",))
    plan = plan_pushdown(stage)
    assert plan is not None and plan.counted_fields == ["bytes"] and plan.numeric_fields == ["bytes"]
    inner = plan.aggs["g0"]["aggs"]
    assert list(inner.values()) == [{"stats": {"field": "bytes"}}]      # one aggregation for both
    response = {"hits": {"total": {"value": 5}}, "aggregations": {"g0": {"buckets": [
        {"key": "GetObject", "doc_count": 5, list(inner)[0]: {"count": 3, "sum": 30.0, "min": 5.0, "max": 20.0, "avg": 10.0}},
    ]}}}
    assert plan.read(response) == (["eventName", "held", "sum_bytes", "count"], [["GetObject", 3, 30, 5]], False)
    assert plan_pushdown(ast.Stats((agg("count"), agg("sum", "bytes")))).counted_fields == []
    assert plan_pushdown(ast.Timechart(60, (agg("count", "bytes"),))).counted_fields == ["bytes"]
    assert plan_pushdown(ast.Stats((agg("count", "bytes"),))).counted_fields == ["bytes"]
    # Not of a field that is not a dynamic one, and not where a long string cannot be found.
    for name in ("_time", "_type", "_id", "user*"):
        assert plan_pushdown(ast.Stats((agg("count", name),))) is None, name
    old_index = PROFILES["full"]._replace(long_paths=False)
    assert plan_pushdown(stage, old_index) is None
    assert plan_pushdown(ast.Stats((agg("sum", "bytes"),)), old_index) is not None


#: `count(f)`: pushed down by the executor when the engine's count of values is the count
#: of events, read from the events otherwise. Also used by the live test.
COUNTS = [
    ast.Stats((agg("count", "bytes", alias="held"), agg("count")), ("eventName",)),
    ast.Stats((agg("count", "bytes"), agg("count", "status"), agg("count", "latency"), agg("count", "delta"))),
    ast.Stats((agg("count", "requestParameters.maxResults", alias="asked"), agg("sum", "bytes")), ("_type",)),
    ast.Stats((agg("count", "tags"),), ("_type",)),                 # text, and several values
    ast.Stats((agg("count", "readOnly"),)),                         # booleans
    ast.Stats((agg("count", "nosuchfield"), agg("count"))),
    ast.Timechart(600, (agg("count", "bytes"), agg("count"))),
    ast.Timechart(600, (agg("count", "status"),), "_type"),
]


@pytest.mark.parametrize("stage", COUNTS, ids=lambda stage: repr(stage)[:70])
def test_count_of_a_field_through_the_executor_equals_run_stages(corpus, stage):
    from trailgrep.engine.fake import stored_event
    from trailgrep.query.execute import execute
    fake, events = corpus
    stored = [stored_event(event) for event in events]
    want = run_stages(stored, [stage])
    result = execute(ast.Query(ast.MatchAll(), (stage,), ("corpus",)), fake, None, None)
    rows = [[cell.replace(".000Z", "Z") if isinstance(cell, str) else cell for cell in row]
            for row in want.rows]       # `execute` spells a time as the engine does
    assert result.columns == want.columns and result.rows == rows, result.meta
    assert result.meta["partial"] is False and result.meta["exact"] is True


#: `values(f)`: a `terms` aggregation when the field holds text only, read from the events
#: otherwise. Also used by the live test.
VALUE_LISTS = [
    ast.Stats((agg("dc", "eventName", alias="names"), agg("count"), agg("values", "eventName", alias="shown"),
               agg("values", "userAgent", alias="agents")), ("sourceIPAddress",)),
    ast.Stats((agg("values", "userIdentity.userName", alias="who"), agg("count")), ("eventName",)),
    ast.Stats((agg("values", "eventName"), agg("values", "_type"))),
    ast.Stats((agg("values", "tags"), agg("max", "bytes")), ("_type",)),
    ast.Stats((agg("values", "status"),), ("_type",)),               # numbers: read from the events
    ast.Stats((agg("values", "readOnly"), agg("values", "nosuchfield")), ("_type",)),
    ast.Timechart(600, (agg("values", "eventName"), agg("count"))),
]


@pytest.mark.parametrize("stage", VALUE_LISTS, ids=lambda stage: repr(stage)[:70])
def test_values_through_the_executor_equal_run_stages(corpus, stage):
    from trailgrep.engine.fake import stored_event
    from trailgrep.query.execute import execute
    fake, events = corpus
    stored = [stored_event(event) for event in events]
    want = run_stages(stored, [stage])
    result = execute(ast.Query(ast.MatchAll(), (stage,), ("corpus",)), fake, None, None)
    rows = [[cell.replace(".000Z", "Z") if isinstance(cell, str) else cell for cell in row]
            for row in want.rows]       # `execute` spells a time as the engine does
    assert result.columns == want.columns and result.rows == rows, result.meta
    assert result.meta["partial"] is False and result.meta["exact"] is True


def test_values_is_planned_as_a_terms_aggregation_of_one_more_than_the_limit():
    from trailgrep.engine import PROFILES
    from trailgrep.query.stages import MAX_VALUES
    stage = VALUE_LISTS[0]
    plan = plan_pushdown(stage)
    assert plan.values_fields == ["eventName", "userAgent"] and plan.counted_fields == []
    inner = plan.aggs["g0"]["aggs"]
    assert {"terms": {"field": "eventName", "size": MAX_VALUES + 1}} in inner.values()
    assert plan.guards == []         # a long string is counted by the executor, not a reason to scan
    bucket = {"key": "198.51.100.7", "doc_count": 4}
    for name, body in inner.items():
        if "terms" in body:
            bucket[name] = {"buckets": [{"key": "b", "doc_count": 3}, {"key": "a", "doc_count": 1}],
                            "sum_other_doc_count": 0}
        else:
            bucket[name] = {"value": 2.0}
    response = {"hits": {"total": {"value": 4}}, "aggregations": {"g0": {"buckets": [bucket]}}}
    columns, rows, approximate, cut = plan.read_detail(response)
    assert rows == [["198.51.100.7", 2, 4, ["a", "b"], ["a", "b"]]] and plan.values_cut is False
    list(bucket.values())[-1]["sum_other_doc_count"] = 5
    assert plan.read_detail(response)[2] is True and plan.values_cut is True
    assert plan_pushdown(stage, PROFILES["full"]._replace(long_paths=False)) is None
