"""An aggregate must not be named like a field it is grouped by.

A row holds one value for a name. `stats count() as host by host` answered with two columns
named `host` that both held the count: the aggregate was written over the value of the
group, so the hosts were gone from the answer and nothing said so. The same happened to
`stats count() by count`, to `top count` (which names its own columns `count` and
`percent`) and to a `timechart` aggregate named `_time`.

The language already refuses a name that is used twice (two aggregates of one name, a
variable bound twice), so these are refused as well, with the way to write the query.
"""

import pytest

from trailgrep.engine.fake import FakeEngine
from trailgrep.query import QueryError, ast, execute, parse
from trailgrep.query.stages import run_stages


@pytest.fixture()
def engine():
    engine = FakeEngine()
    engine.create_index("main")
    engine.add("main", [
        {"_time": "2026-12-24T09:5%d:00Z" % n, "host": "web-%d" % (n % 2), "user": "u%d" % (n % 3),
         "count": "c%d" % (n % 2), "percent": "p%d" % (n % 2), "bytes": 10 * n, "n": "n%d" % (n % 2)}
        for n in range(6)])
    return engine


def answer(engine, text):
    found = execute(parse(text), engine, None, None, limit=100)
    return list(found.columns), [list(row) for row in found.rows]


CLASHES = [
    "* | stats count() as host by host",
    "* | stats count() by count",
    "* | stats count() as n by n",
    "* | stats sum(bytes) as user by host, user",
    "* | stats values(user) as host by host",
    "* | stats count() as events, dc(user) as host by host",
    "* | count by count",
    "* | dc user as host by host",
    "* | groupbycount count",
    "* | timechart span=1h count() as host by host",
    "* | timechart span=1h count() as _time",
    "* | timechart span=1h count() by _time",
    "* | top count",
    "* | top percent",
    "* | top 5 host, count",
    "* | rare count",
]


@pytest.mark.parametrize("text", CLASHES)
def test_an_aggregate_named_like_a_field_it_is_grouped_by_is_refused(engine, text):
    with pytest.raises(QueryError) as caught:
        answer(engine, text)
    message = str(caught.value)
    assert "used twice" in message or "would be lost" in message or "second one" in message
    assert "at character" in message


def test_the_refusal_names_the_column_and_the_way_out():
    with pytest.raises(QueryError) as caught:
        parse("* | stats count() as host by host")
    message = str(caught.value)
    assert "`host`" in message and "`as`" in message
    with pytest.raises(QueryError) as caught:
        parse("* | top count")
    assert "stats count() as events by count | sort -events" in str(caught.value)
    with pytest.raises(QueryError) as caught:
        parse("* | rare 3 percent")
    assert "stats count() as events by percent | sort events" in str(caught.value)


def test_what_the_refusal_says_to_write_keeps_the_values_of_the_field(engine):
    columns, rows = answer(engine, "* | stats count() as events by count | sort -events")
    assert columns == ["count", "events"]
    assert sorted(rows) == [["c0", 3], ["c1", 3]]
    columns, rows = answer(engine, "* | stats count() as events by host")
    assert columns == ["host", "events"]
    assert sorted(rows) == [["web-0", 3], ["web-1", 3]]


@pytest.mark.parametrize("text, columns", [
    ("* | stats count() by host", ["host", "count"]),
    ("* | stats count() as events, dc(user) as users by host", ["host", "events", "users"]),
    ("* | count by host", ["host", "count"]),
    ("* | groupbycount host", ["host", "count"]),
    ("* | top host", ["host", "count", "percent"]),
    ("* | rare user", ["user", "count", "percent"]),
    ("* | timechart span=1h count() by host", ["_time", "host", "count"]),
    ("* | timechart span=1h count() as events", ["_time", "events"]),
])
def test_names_that_do_not_clash_are_answered_as_before(engine, text, columns):
    found, rows = answer(engine, text)
    assert found == columns
    assert rows


def test_a_stage_made_in_code_does_not_write_over_its_group_either():
    events = [{"_time": "2026-12-24T09:50:00Z", "host": "web-0"},
              {"_time": "2026-12-24T09:51:00Z", "host": "web-1"}]
    clash = ast.Agg("count", None, None, "host")
    with pytest.raises(QueryError) as caught:
        run_stages(events, [ast.Stats((clash,), ("host",))])
    assert "`host` is used twice" in str(caught.value)
    with pytest.raises(QueryError):
        run_stages(events, [ast.Timechart(3600, (clash,), "host")])
    with pytest.raises(QueryError):
        run_stages(events, [ast.Timechart(3600, (ast.Agg("count", None, None, "_time"),), None)])
    kept = run_stages(events, [ast.Stats((ast.Agg("count", None, None, "events"),), ("host",))])
    assert list(kept.columns) == ["host", "events"]
