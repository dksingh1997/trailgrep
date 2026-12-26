"""Pipeline stages in memory, built from AST nodes. Expected values are worked out by hand
from the seven events below."""

import copy
import math
import time

import pytest

from trailgrep.query import QueryError, Result, ast
from trailgrep.query.stages import run_stages, sort_key

B, U, L, C, F = ast.Binary, ast.Unary, ast.Lit, ast.Col, ast.Call

# Newest first, as the executor delivers them.
EVENTS = [
    {"_time": "2026-12-20T10:09:00.000Z", "user": "alice", "action": "login", "bytes": 100, "status": 200,
     "ip": "198.51.100.7", "tags": ["a", "b"], "actor": {"name": "Alice", "geo": {"country": "DE"}}},
    {"_time": "2026-12-20T10:07:30.000Z", "user": "bob", "action": "login", "bytes": 300, "status": 500,
     "ip": "203.0.113.9", "tags": ["b"], "actor": {"name": "Bob"}},
    {"_time": "2026-12-20T10:06:00.000Z", "user": "alice", "action": "upload", "bytes": "50", "status": 200,
     "ip": "198.51.100.7", "tags": ["a", "a", "c"]},
    {"_time": "2026-12-20T10:04:59.999Z", "user": "carol", "action": "login", "bytes": 250, "status": 404,
     "ip": "10.1.2.3"},
    {"_time": "2026-12-20T10:02:00.000Z", "user": "alice", "action": "delete", "status": 200,
     "ip": "198.51.100.8", "tags": []},
    {"_time": "2026-12-20T10:00:00.000Z", "user": "bob", "action": "upload", "bytes": 1.5, "status": "n/a",
     "ip": "2001:db8::1"},
    {"_time": "2026-12-20T09:58:00.000Z", "action": "login", "bytes": 10, "status": 200},
]
PRISTINE = copy.deepcopy(EVENTS)


def A(func, field=None, alias=None, arg=None, extra=(), expr=None):
    return ast.Agg(func, field, arg, alias or (func if field is None else "%s_%s" % (func, field)), tuple(extra), expr)


def run(stages, events=None, **kwargs):
    return run_stages(EVENTS if events is None else events, list(stages), **kwargs)


def table(stages, events=None, **kwargs):
    result = run(stages, events, **kwargs)
    assert result.is_table and result.events is None
    return result.columns, result.rows


def one_row(*aggs, **kwargs):
    columns, rows = table([ast.Stats(tuple(aggs))], **kwargs)
    assert len(rows) == 1
    return dict(zip(columns, rows[0]))


def users(result):
    return [event.get("user") for event in result.events]


def times(result):
    return [event["_time"][11:19] for event in result.events]


# --------------------------------------------------------------------------- events stay events


def test_no_stages_returns_the_events_and_counts_them():
    result = run([])
    assert isinstance(result, Result) and not result.is_table
    assert result.events == EVENTS and result.events is not EVENTS
    assert result.columns is None and result.rows is None
    assert result.meta["matched"] == 7
    assert run_stages(iter(EVENTS), ()).meta["matched"] == 7
    assert run_stages([], []).events == [] and run_stages([], []).meta["matched"] == 0


def test_where_head_tail_keep_events():
    result = run([ast.Where(B("==", C("user"), L("alice")))])
    assert users(result) == ["alice"] * 3 and all(a is b for a, b in zip(result.events, [EVENTS[0], EVENTS[2], EVENTS[4]]))
    assert result.meta["matched"] == 7  # input events, not surviving ones
    assert times(run([ast.Where(B(">", C("bytes"), L(60)))])) == ["10:09:00", "10:07:30", "10:04:59"]
    assert users(run([ast.Where(U("not", C("user")))])) == [None]
    assert users(run([ast.Where(ast.Match(ast.Not(ast.Exists("user"))))])) == [None]
    assert users(run([ast.Where(ast.Match(ast.Term("ip", ":", ast.Value("198.51.100.0/24"))))])) == ["alice"] * 3
    assert run([ast.Where(L(None))]).events == [] and len(run([ast.Where(L(True))]).events) == 7
    assert times(run([ast.Head(2)])) == ["10:09:00", "10:07:30"]
    assert times(run([ast.Tail(2)])) == ["10:00:00", "09:58:00"]
    assert run([ast.Head(0)]).events == [] and run([ast.Tail(0)]).events == []
    assert len(run([ast.Head(100)]).events) == 7 and len(run([ast.Tail(100)]).events) == 7
    assert times(run([ast.Head(5), ast.Tail(2)])) == ["10:04:59", "10:02:00"]
    assert run([ast.Head(-1)]).events == [] and run([ast.Tail(-3)]).events == []


def test_sort_on_events():
    by_bytes = run([ast.Sort((ast.SortKey("bytes"),))])
    # numbers ascending, the numeric string "50" sorts as 50, the missing value is last
    assert [e.get("bytes") for e in by_bytes.events] == [1.5, 10, "50", 100, 250, 300, None]
    down = run([ast.Sort((ast.SortKey("bytes", True),))])
    assert [e.get("bytes") for e in down.events] == [300, 250, 100, "50", 10, 1.5, None]  # missing still last
    status = run([ast.Sort((ast.SortKey("status"),))])
    assert [e["status"] for e in status.events] == [200, 200, 200, 200, 404, 500, "n/a"]  # numbers before strings
    assert times(status)[:4] == ["10:09:00", "10:06:00", "10:02:00", "09:58:00"]  # stable
    status_down = run([ast.Sort((ast.SortKey("status", True),))])
    assert [e["status"] for e in status_down.events] == ["n/a", 500, 404, 200, 200, 200, 200]
    assert times(status_down)[3:] == ["10:09:00", "10:06:00", "10:02:00", "09:58:00"]  # stable when descending too
    two = run([ast.Sort((ast.SortKey("user"), ast.SortKey("bytes", True)))])
    assert [(e.get("user"), e.get("bytes")) for e in two.events] == [
        ("alice", 100), ("alice", "50"), ("alice", None), ("bob", 300), ("bob", 1.5), ("carol", 250), (None, 10)]
    assert users(run([ast.Sort((ast.SortKey("user", True),))])) == ["carol", "bob", "bob", "alice", "alice", "alice", None]
    nested = run([ast.Sort((ast.SortKey("actor.name", True),))])
    assert [e.get("actor", {}).get("name") for e in nested.events][:3] == ["Bob", "Alice", None]
    assert run([ast.Sort((ast.SortKey("nope"),))]).events == EVENTS  # nothing to sort on: order kept
    assert times(run([ast.Sort((ast.SortKey("_time"),))])) == [e["_time"][11:19] for e in reversed(EVENTS)]


def test_sort_key_order():
    values = ["b", 10, "9", None, 2.5, "a", True, "10.5", "B", float("nan"), -1, ["z", "y"], [], {}]
    present = sorted((v for v in values if sort_key(v) is not None), key=sort_key)
    assert present == [-1, 2.5, "9", 10, "10.5", "B", "a", "b", True, ["z", "y"]]
    assert [v for v in values if sort_key(v) is None][0] is None
    assert sort_key(float("nan")) is None and sort_key([]) is None and sort_key({}) is None


def test_dedup_keeps_the_first_record_per_key():
    assert times(run([ast.Dedup(("user",))])) == ["10:09:00", "10:07:30", "10:04:59", "09:58:00"]
    assert users(run([ast.Dedup(("user",))])) == ["alice", "bob", "carol", None]  # missing is a key too
    assert times(run([ast.Dedup(("user", "action"))])) == ["10:09:00", "10:07:30", "10:06:00", "10:04:59", "10:02:00", "10:00:00", "09:58:00"]
    assert times(run([ast.Dedup(("status",))])) == ["10:09:00", "10:07:30", "10:04:59", "10:00:00"]
    assert len(run([ast.Dedup(("nope",))]).events) == 1
    mixed = [{"k": 1}, {"k": 1.0}, {"k": "1"}, {"k": True}, {"k": "true"}, {"k": [1, 2]}]
    assert run([ast.Dedup(("k",))], mixed).events == [{"k": 1}, {"k": "1"}, {"k": True}]


def test_eval_on_events_gives_shallow_copies():
    result = run([ast.Eval("kb", B("/", C("bytes"), L(1000))), ast.Eval("actor.geo.city", L("Berlin")),
                  ast.Eval("user", F("upper", (C("user"),)))])
    assert not result.is_table and len(result.events) == 7
    first = result.events[0]
    assert first["kb"] == 0.1 and first["user"] == "ALICE"
    assert first["actor"] == {"name": "Alice", "geo": {"country": "DE", "city": "Berlin"}}
    assert result.events[2]["kb"] == 0.05 and result.events[4]["kb"] is None
    assert result.events[3]["actor"] == {"geo": {"city": "Berlin"}}  # the path is created
    assert EVENTS == PRISTINE and first is not EVENTS[0]  # the input is never changed
    assert first["tags"] is EVENTS[0]["tags"]  # shallow: untouched values are shared
    # a later stage sees the new column, and a scalar in the way becomes a dotted key
    assert users(run([ast.Eval("big", B(">", C("bytes"), L(200))), ast.Where(C("big"))])) == ["bob", "carol"]
    odd = run([ast.Eval("user.domain", L("example.com")), ast.Where(B("==", C("user.domain"), L("example.com")))])
    assert len(odd.events) == 7 and odd.events[0]["user"] == "alice" and odd.events[0]["user.domain"] == "example.com"
    assert run([ast.Eval("parts", F("split", (C("ip"), L("."))))]).events[0]["parts"] == ["198", "51", "100", "7"]
    assert run([ast.Eval("age", B("-", F("now", ()), F("to_epoch", (C("_time"),))))], now=1797761400).events[0]["age"] == 60


def test_rex_on_events_and_tables():
    result = run([ast.Rex("ip", r"^(?P<net>\d+\.\d+)\.(?<host>\d+\.\d+)$")])
    assert not result.is_table
    assert [(e.get("net"), e.get("host")) for e in result.events[:4]] == [
        ("198.51", "100.7"), ("203.0", "113.9"), ("198.51", "100.7"), ("10.1", "2.3")]
    assert "net" not in result.events[5] and result.events[5] is EVENTS[5]  # no match: untouched
    assert result.events[6] is EVENTS[6] and EVENTS == PRISTINE
    nested = run([ast.Rex("actor.name", r"(?P<initial>^.)")])
    assert nested.events[0]["initial"] == "A" and nested.events[1]["initial"] == "B" and "initial" not in nested.events[2]
    multi = run([ast.Rex("tags", r"(?P<tag>[bc])")])  # the first leaf that matches
    assert [e.get("tag") for e in multi.events[:3]] == ["b", "b", "c"]
    columns, rows = table([ast.Fields(("user", "ip")), ast.Rex("ip", r"^(?P<first>\d+)\.(?P<second>\d+)?")])
    assert columns == ["user", "ip", "first", "second"]
    assert rows[0] == ["alice", "198.51.100.7", "198", "51"] and rows[5] == ["bob", "2001:db8::1", None, None]
    assert rows[6] == [None, None, None, None]
    optional = table([ast.Fields(("ip",)), ast.Rex("ip", r"(?P<a>\d+)\.(?P<b>x)?")])[1]
    assert optional[0] == ["198.51.100.7", "198", None]  # a group that did not take part is null
    number = table([ast.Fields(("status",)), ast.Rex("status", r"^(?P<class>\d)")])[1]
    assert [row[1] for row in number] == ["2", "5", "2", "4", "2", None, "2"]  # number leaves by string form
    for bad in (ast.Rex("ip", "("), ast.Rex("ip", r"\d+")):
        with pytest.raises(QueryError):
            run([bad])
    with pytest.raises(QueryError):
        run([ast.Rex("ip", "(?P<x")], events=[])  # a bad regex is an error even with no input


def test_rename_on_events_and_tables():
    result = run([ast.Rename((("user", "who"), ("actor.name", "display"), ("nope", "x")))])
    assert not result.is_table
    assert result.events[0]["who"] == "alice" and "user" not in result.events[0]
    assert result.events[0]["display"] == "Alice" and result.events[0]["actor"] == {"geo": {"country": "DE"}}
    assert result.events[6] is EVENTS[6] and EVENTS == PRISTINE  # nothing to rename: same object
    moved = run([ast.Rename((("actor.geo.country", "geo.cc"),))]).events[0]
    assert moved["geo"] == {"cc": "DE"} and moved["actor"] == {"name": "Alice", "geo": {}}
    assert users(run([ast.Rename((("user", "who"),)), ast.Where(B("==", C("who"), L("bob")))])) == [None, None]
    columns, rows = table([ast.Stats((A("count"),), ("user",)), ast.Rename((("count", "n"), ("user", "who"), ("zzz", "y")))])
    assert columns == ["who", "n"] and rows == [["alice", 3], ["bob", 2], ["carol", 1]]
    columns, rows = table([ast.Stats((A("count"), A("dc", "ip")), ("user",)), ast.Rename((("dc_ip", "count"),))])
    assert columns == ["user", "count"] and rows == [["alice", 2], ["bob", 2], ["carol", 1]]  # replaces a column
    assert table([ast.Fields(("user",)), ast.Rename((("user", "user"),))])[0] == ["user"]


def test_fields_and_table():
    columns, rows = table([ast.Fields(("user", "bytes", "tags", "actor.geo.country", "nope"))])
    assert columns == ["user", "bytes", "tags", "actor.geo.country", "nope"]
    assert rows[0] == ["alice", 100, ["a", "b"], "DE", None]  # several leaves stay a list
    assert rows[1] == ["bob", 300, "b", None, None]  # one leaf is that leaf
    assert rows[4] == ["alice", None, None, None, None] and rows[6][0] is None and len(rows) == 7
    assert table([ast.Fields(("user", "user", "ip"))])[0] == ["user", "ip"]
    # dropping from events keeps them events
    dropped = run([ast.Fields(("bytes", "actor.geo", "nope"), True)])
    assert not dropped.is_table and "bytes" not in dropped.events[0] and dropped.events[0]["actor"] == {"name": "Alice"}
    assert dropped.events[4] is EVENTS[4] and EVENTS == PRISTINE
    # on a table: keep in the order given, add missing columns as null, or drop
    base = [ast.Stats((A("count"), A("sum", "bytes")), ("user",))]
    assert table(base + [ast.Fields(("sum_bytes", "user"))]) == (["sum_bytes", "user"], [[150, "alice"], [301.5, "bob"], [250, "carol"]])
    assert table(base + [ast.Fields(("user", "extra"))]) == (["user", "extra"], [["alice", None], ["bob", None], ["carol", None]])
    assert table(base + [ast.Fields(("count", "nope"), True)]) == (["user", "sum_bytes"], [["alice", 150], ["bob", 301.5], ["carol", 250]])
    # after a table exists everything works on rows
    columns, rows = table([ast.Fields(("user", "bytes")), ast.Where(B(">=", C("bytes"), L(100))),
                           ast.Eval("kb", B("/", C("bytes"), L(100))), ast.Sort((ast.SortKey("bytes"),)),
                           ast.Dedup(("user",)), ast.Head(2)])
    assert columns == ["user", "bytes", "kb"] and rows == [["alice", 100, 1], ["carol", 250, 2.5]]
    columns, rows = table([ast.Fields(("user", "tags")), ast.Eval("n", F("mvcount", (C("tags"),))), ast.Tail(5), ast.Head(2)])
    assert rows == [["alice", ["a", "a", "c"], 3], ["carol", None, 0]]
    assert table([ast.Fields(("user",)), ast.Eval("user", F("upper", (C("user"),))), ast.Head(1)]) == (["user"], [["ALICE"]])


# --------------------------------------------------------------------------- stats


def test_stats_without_by_is_one_row():
    row = one_row(A("count"), A("count", "user"), A("count", "bytes"), A("count", "nope"), A("sum", "bytes"),
                  A("avg", "bytes"), A("min", "bytes"), A("max", "bytes"), A("dc", "user"), A("dc", "status"), A("dc", "ip"))
    assert row == {
        "count": 7, "count_user": 6, "count_bytes": 6, "count_nope": 0,
        "sum_bytes": 711.5,  # 100 + 300 + "50" + 250 + 1.5 + 10
        "avg_bytes": 711.5 / 6, "min_bytes": 1.5, "max_bytes": 300,
        "dc_user": 3, "dc_status": 4, "dc_ip": 5,
    }
    assert isinstance(row["count"], int) and isinstance(row["avg_bytes"], float)
    columns, rows = table([ast.Stats((A("count", alias="n"), A("sum", "bytes", "total")))])
    assert columns == ["n", "total"] and rows == [[7, 711.5]]


def test_min_max_numbers_or_string_order():
    row = one_row(A("min", "status"), A("max", "status"), A("min", "user"), A("max", "user"), A("min", "nope"),
                  A("max", "_time"), A("min", "tags"), A("max", "tags"))
    # status has a non-number ("n/a"), so every value compares by string form
    assert row["min_status"] == "200" and row["max_status"] == "n/a"
    assert row["min_user"] == "alice" and row["max_user"] == "carol" and row["min_nope"] is None
    assert row["max__time"] == "2026-12-20T10:09:00Z" and row["min_tags"] == "a" and row["max_tags"] == "c"
    numeric = [{"v": 9}, {"v": "10"}, {"v": 2.5}, {"v": [100, -1]}]
    assert one_row(A("min", "v"), A("max", "v"), events=numeric) == {"min_v": -1, "max_v": 100}  # 9 < "10" as numbers
    assert one_row(A("min", "v"), A("max", "v"), events=numeric + [{"v": True}]) == {"min_v": "-1", "max_v": "true"}


def test_sum_and_avg_ignore_non_numeric_leaves():
    events = [{"v": 1}, {"v": "2"}, {"v": "x"}, {"v": True}, {"v": None}, {"v": [3, "4.5", "y"]}, {}]
    row = one_row(A("sum", "v"), A("avg", "v"), A("count", "v"), events=events)
    assert row == {"sum_v": 10.5, "avg_v": 10.5 / 4, "count_v": 5}
    ints = one_row(A("sum", "v"), A("avg", "v"), events=[{"v": 2}, {"v": 4}])
    assert ints == {"sum_v": 6, "avg_v": 3.0} and isinstance(ints["sum_v"], int)
    assert one_row(A("sum", "v"), A("avg", "v"), events=[{"v": "x"}]) == {"sum_v": None, "avg_v": None}


def test_percentiles_interpolate_between_closest_ranks():
    # bytes sorted: 1.5, 10, 50, 100, 250, 300; rank = p/100 * 5
    row = one_row(A("percentile", "bytes", "p50", 50.0), A("percentile", "bytes", "p90", 90.0), A("percentile", "bytes", "p25", 25.0),
                  A("percentile", "bytes", "p0", 0.0), A("percentile", "bytes", "p100", 100.0), A("percentile", "bytes", "p20", 20.0),
                  A("percentile", "nope", "none", 50.0), A("percentile", "user", "text", 50.0))
    assert row == {"p50": 75.0, "p90": 275.0, "p25": 20.0, "p0": 1.5, "p100": 300, "p20": 10, "none": None, "text": None}
    ints = [{"v": v} for v in (4, 1, 3, 2)]
    got = one_row(A("percentile", "v", "p50", 50), A("percentile", "v", "p95", 95.0), A("percentile", "v", "p99", 99.0),
                  A("percentile", "v", "p33", 33.0), A("median", "v", "med"), A("p90", "v", "p90"), events=ints)
    assert got["p50"] == 2.5 and got["med"] == 2.5 and got["p95"] == pytest.approx(3.85) and got["p99"] == pytest.approx(3.97)
    assert got["p33"] == pytest.approx(1.99) and got["p90"] == pytest.approx(3.7)
    odd = one_row(A("percentile", "v", "p50", 50.0), A("percentile", "v", "p75", 75.0), events=[{"v": v} for v in (5, 1, 3)])
    assert odd == {"p50": 3, "p75": 4} and isinstance(odd["p75"], int)  # exact, no float noise
    assert one_row(A("percentile", "v", "p", 95.0), events=[{"v": 7}]) == {"p": 7}
    hundred = [{"v": v} for v in range(1, 101)]
    assert one_row(A("percentile", "v", "p", 95.0), events=hundred)["p"] == pytest.approx(95.05)
    assert one_row(A("percentile", "v", "p", 150.0), events=hundred)["p"] == 100  # clamped
    for bad in (A("percentile", "v", "p", None), A("percentile", "v", "p", float("nan"))):
        with pytest.raises(QueryError):
            run([ast.Stats((bad,))])


def test_stdev_var_mode_values():
    columns, rows = table([ast.Stats((A("stdev", "bytes"), A("var", "bytes"), A("mode", "action"), A("values", "action")), ("user",))])
    assert columns == ["user", "stdev_bytes", "var_bytes", "mode_action", "values_action"]
    alice, bob, carol = rows
    # alice: 100 and "50": mean 75, variance (25^2 + 25^2) / 1 = 1250
    assert alice[1] == pytest.approx(math.sqrt(1250.0)) and alice[2] == pytest.approx(1250.0)
    # bob: 300 and 1.5: mean 150.75, variance 2 * 149.25^2 = 44551.125
    assert bob[1] == pytest.approx(math.sqrt(44551.125)) and bob[2] == pytest.approx(44551.125)
    assert carol[1] is None and carol[2] is None  # one value: null
    assert alice[3] == "delete" and alice[4] == ["delete", "login", "upload"]  # three-way tie: smallest value
    assert bob[3] == "login" and carol[3] == "login" and carol[4] == ["login"]
    row = one_row(A("mode", "action"), A("mode", "status"), A("mode", "nope"), A("values", "user"), A("values", "status"),
                  A("values", "nope"), A("values", "tags"), A("var", "nope"), A("stdev", "user"))
    assert row == {"mode_action": "login", "mode_status": 200, "mode_nope": None, "values_user": ["alice", "bob", "carol"],
                   "values_status": [200, 404, 500, "n/a"], "values_nope": None, "values_tags": ["a", "b", "c"],
                   "var_nope": None, "stdev_user": None}
    many = [{"v": i} for i in range(250, 0, -1)]
    values = one_row(A("values", "v"), events=many)["values_v"]
    assert values == list(range(1, 101))  # sorted, at most 100
    spread = one_row(A("var", "v"), A("stdev", "v"), events=[{"v": v} for v in (2, 4, 4, 4, 5, 5, 7, 9)])
    assert spread["var_v"] == pytest.approx(32 / 7.0) and spread["stdev_v"] == pytest.approx(math.sqrt(32 / 7.0))


def test_first_last_earliest_latest():
    row = one_row(A("first", "user"), A("last", "user"), A("first", "bytes"), A("last", "bytes"), A("first", "nope"),
                  A("earliest"), A("latest"), A("first", "tags"), A("last", "actor.name"), A("earliest", "user"), A("latest", "bytes"))
    assert row == {
        "first_user": "bob",  # 10:00:00; the 09:58 event has no user
        "last_user": "alice", "first_bytes": 10, "last_bytes": 100, "first_nope": None,
        "earliest": "2026-12-20T09:58:00Z", "latest": "2026-12-20T10:09:00Z",
        "first_tags": "a", "last_actor.name": "Alice", "earliest_user": "bob", "latest_bytes": 100,
    }
    shuffled = [EVENTS[i] for i in (3, 6, 0, 5, 1, 4, 2)]
    assert one_row(A("first", "user"), A("last", "user"), A("earliest"), A("latest"), events=shuffled) == {
        "first_user": "bob", "last_user": "alice", "earliest": "2026-12-20T09:58:00Z", "latest": "2026-12-20T10:09:00Z"}
    columns, rows = table([ast.Stats((A("first", "action"), A("last", "action"), A("earliest"), A("latest")), ("user",))])
    assert rows[0] == ["alice", "delete", "login", "2026-12-20T10:02:00Z", "2026-12-20T10:09:00Z"]
    assert rows[1] == ["bob", "upload", "login", "2026-12-20T10:00:00Z", "2026-12-20T10:07:30Z"]
    # equal times: input is newest first, so `first` is the later record and `last` the earlier one
    same = [{"_time": "2026-12-20T10:00:00Z", "v": "x"}, {"_time": "2026-12-20T10:00:00.000Z", "v": "y"}]
    assert one_row(A("first", "v"), A("last", "v"), A("earliest"), events=same) == {
        "first_v": "y", "last_v": "x", "earliest": "2026-12-20T10:00:00Z"}
    zoned = [{"_time": "2026-12-20T12:00:00+02:00", "v": "late"}, {"_time": "2026-12-20T10:30:00Z", "v": "later"}]
    assert one_row(A("first", "v"), A("latest"), events=zoned) == {"first_v": "late", "latest": "2026-12-20T10:30:00Z"}
    # rows without _time: input order
    plain = [{"v": "one"}, {"v": "two"}, {"w": 1}, {"v": "three"}]
    assert one_row(A("first", "v"), A("last", "v"), A("earliest"), A("latest"), events=plain) == {
        "first_v": "one", "last_v": "three", "earliest": None, "latest": None}


# --------------------------------------------------------------------------- grouping


def test_stats_by_orders_rows_by_the_group_values():
    assert table([ast.Stats((A("count"),), ("user",))]) == (["user", "count"], [["alice", 3], ["bob", 2], ["carol", 1]])
    columns, rows = table([ast.Stats((A("count"), A("sum", "bytes"), A("dc", "ip")), ("user", "action"))])
    assert columns == ["user", "action", "count", "sum_bytes", "dc_ip"]
    assert rows == [
        ["alice", "delete", 1, None, 1], ["alice", "login", 1, 100, 1], ["alice", "upload", 1, 50, 1],
        ["bob", "login", 1, 300, 1], ["bob", "upload", 1, 1.5, 1], ["carol", "login", 1, 250, 1],
    ]
    # numbers before strings, and an event with no leaf for the field is left out
    assert table([ast.Stats((A("count"),), ("status",))])[1] == [[200, 4], [404, 1], [500, 1], ["n/a", 1]]
    assert table([ast.Stats((A("count"),), ("actor.geo.country",))])[1] == [["DE", 1]]
    assert table([ast.Stats((A("count"),), ("nope",))]) == (["nope", "count"], [])
    assert table([ast.Stats((A("count"),), ("user", "nope"))])[1] == []
    numbers = [{"k": 10}, {"k": 9}, {"k": "9"}, {"k": 10.0}, {"k": "x"}, {"k": True}, {"k": "true"}, {"k": None}, {}]
    assert table([ast.Stats((A("count"),), ("k",))], numbers)[1] == [[9, 1], ["9", 1], [10, 2], [True, 2], ["x", 1]]


def test_multi_valued_grouping_counts_once_per_distinct_value():
    # tags: [a, b], [b], [a, a, c], none, [], none, none
    assert table([ast.Stats((A("count"), A("sum", "bytes")), ("tags",))]) == (
        ["tags", "count", "sum_bytes"], [["a", 2, 150], ["b", 2, 400], ["c", 1, 50]])
    assert table([ast.Stats((A("count"),), ("user", "tags"))])[1] == [
        ["alice", "a", 2], ["alice", "b", 1], ["alice", "c", 1], ["bob", "b", 1]]
    arrays = [{"r": [{"t": "x", "n": 1}, {"t": "y", "n": 2}]}, {"r": [{"t": "x", "n": 3}, {"t": "x"}]}, {"r": []}]
    assert table([ast.Stats((A("count"), A("sum", "r.n"), A("values", "r.n")), ("r.t",))], arrays)[1] == [
        ["x", 2, 6, [1, 2, 3]], ["y", 1, 3, [1, 2]]]
    cross = [{"a": [1, 2], "b": ["x", "y"]}, {"a": [2], "b": ["y", "y"]}, {"a": [3]}]
    assert table([ast.Stats((A("count"),), ("a", "b"))], cross)[1] == [[1, "x", 1], [1, "y", 1], [2, "x", 1], [2, "y", 2]]
    # aggregates see every leaf
    row = one_row(A("dc", "tags"), A("count", "tags"), A("values", "tags"), A("mode", "tags"), A("min", "tags"))
    assert row == {"dc_tags": 3, "count_tags": 3, "values_tags": ["a", "b", "c"], "mode_tags": "a", "min_tags": "a"}
    assert one_row(A("sum", "v"), A("avg", "v"), A("max", "v"), events=[{"v": [1, 2]}, {"v": [3]}]) == {"sum_v": 6, "avg_v": 2.0, "max_v": 3}


def test_distinct_count_over_several_fields():
    row = one_row(A("dc", "user", "pairs", extra=("action",)), A("dc", "user", "with_tags", extra=("tags",)),
                  A("dc", "user", "triple", extra=("action", "status")), A("dc", "user", "none", extra=("nope",)))
    # (alice,login) (bob,login) (alice,upload) (carol,login) (alice,delete) (bob,upload); the last event has no user
    assert row == {"pairs": 6, "with_tags": 4, "triple": 6, "none": 0}
    assert table([ast.Stats((A("dc", "action", "n", extra=("status",)),), ("user",))])[1] == [["alice", 3], ["bob", 2], ["carol", 1]]
    assert one_row(A("dc", "v"), events=[{"v": 1}, {"v": 1.0}, {"v": "1"}, {"v": True}, {"v": "true"}, {"v": [2, 2]}]) == {"dc_v": 4}
    with pytest.raises(QueryError):
        run([ast.Stats((A("sum", "bytes", extra=("status",)),))])


def test_aggregates_over_expressions():
    tenth = B("/", C("bytes"), L(10))
    row = one_row(
        A("sum", alias="sum_expr", expr=tenth),
        A("count", alias="count_expr", expr=B(">=", C("status"), L(400))),
        A("count", alias="big", expr=B(">", C("bytes"), L(60))),
        A("avg", alias="avg_expr", expr=F("len", (C("user"),))),
        A("max", alias="max_expr", expr=tenth),
        A("min", alias="min_expr", expr=tenth),
        A("values", alias="values_expr", expr=F("upper", (C("action"),))),
        A("dc", alias="dc_expr", expr=F("lower", (C("user"),))),
        A("percentile", alias="p50_expr", arg=50.0, expr=B("*", C("bytes"), L(2))),
        A("mode", alias="mode_expr", expr=F("if", (B("==", C("status"), L(200)), L("ok"), L("bad")))),
        A("first", alias="first_expr", expr=F("concat", (C("user"), L("/"), C("action")))),
        A("values", alias="parts", expr=F("split", (L("b,a,b"), L(",")))),
        A("count", alias="never", expr=C("nope")),
    )
    assert row["sum_expr"] == pytest.approx(71.15)  # 10 + 30 + 5 + 25 + 0.15 + 1
    # 500, 404, and "n/a": against text that is not a number the comparison is by string form
    assert row["count_expr"] == 3
    assert row["big"] == 3 and row["avg_expr"] == pytest.approx(26 / 6.0)
    assert row["max_expr"] == 30 and row["min_expr"] == 0.15
    assert row["values_expr"] == ["DELETE", "LOGIN", "UPLOAD"] and row["dc_expr"] == 3
    assert row["p50_expr"] == 150  # doubled: 3, 20, 100, 200, 500, 600 -> midway between 100 and 200
    assert row["mode_expr"] == "ok" and row["first_expr"] == "/login" and row["parts"] == ["a", "b"] and row["never"] == 0
    columns, rows = table([ast.Stats((A("count", alias="big", expr=B(">", C("bytes"), L(60))),
                                      A("sum", alias="kb", expr=B("/", C("bytes"), L(50)))), ("user",))])
    assert columns == ["user", "big", "kb"] and rows == [["alice", 1, 3], ["bob", 1, 6.03], ["carol", 1, 5]]
    assert one_row(A("sum", alias="s", expr=F("now", ())), now=5)["s"] == 35  # `now` reaches expressions
    with pytest.raises(QueryError):
        run([ast.Stats((A("sum", alias="s", expr=ast.Var("x")),))])


def test_stats_on_a_table():
    by_user = ast.Stats((A("count"), A("sum", "bytes")), ("user",))
    assert table([by_user, ast.Stats((A("sum", "count", "total"), A("max", "count", "most"), A("count", alias="groups")))]) == (
        ["total", "most", "groups"], [[6, 3, 3]])
    assert table([ast.Stats((A("count"),), ("user", "action")), ast.Stats((A("count"),), ("user",))])[1] == [
        ["alice", 3], ["bob", 2], ["carol", 1]]
    assert table([by_user, ast.Where(B(">", C("count"), L(1))), ast.Sort((ast.SortKey("sum_bytes", True),)), ast.Head(1)])[1] == [
        ["bob", 2, 301.5]]
    assert table([by_user, ast.Eval("share", F("round", (B("/", B("*", L(100), C("count")), L(6)), L(1))))])[1] == [
        ["alice", 3, 150, 50], ["bob", 2, 301.5, 33.3], ["carol", 1, 250, 16.7]]
    # a values() cell is multi-valued for later stages
    columns, rows = table([ast.Stats((A("values", "action", "actions"),), ("user",)),
                           ast.Eval("n", F("mvcount", (C("actions"),))), ast.Eval("firstaction", C("actions")),
                           ast.Stats((A("count"),), ("actions",))])
    assert columns == ["actions", "count"] and rows == [["delete", 1], ["login", 3], ["upload", 2]]
    assert table([ast.Fields(("user", "status")), ast.Stats((A("dc", "status"),), ("user",))])[1] == [
        ["alice", 1], ["bob", 2], ["carol", 1]]


# --------------------------------------------------------------------------- timechart


def test_timechart_buckets_are_aligned_to_the_epoch():
    count = (A("count"),)
    assert table([ast.Timechart(300, count)]) == (["_time", "count"], [
        ["2026-12-20T09:55:00Z", 1], ["2026-12-20T10:00:00Z", 3], ["2026-12-20T10:05:00Z", 3]])
    columns, rows = table([ast.Timechart(300, (A("count"), A("sum", "bytes")), "user")])
    assert columns == ["_time", "user", "count", "sum_bytes"]
    assert rows == [  # long format, time then value; the 09:55 bucket has no user and is not filled
        ["2026-12-20T10:00:00Z", "alice", 1, None], ["2026-12-20T10:00:00Z", "bob", 1, 1.5],
        ["2026-12-20T10:00:00Z", "carol", 1, 250],
        ["2026-12-20T10:05:00Z", "alice", 2, 150], ["2026-12-20T10:05:00Z", "bob", 1, 300]]
    assert table([ast.Timechart(300, (A("sum", "bytes"), A("dc", "user")))])[1] == [
        ["2026-12-20T09:55:00Z", 10, 0], ["2026-12-20T10:00:00Z", 251.5, 3], ["2026-12-20T10:05:00Z", 450, 2]]
    assert table([ast.Timechart(3600, count)])[1] == [["2026-12-20T09:00:00Z", 1], ["2026-12-20T10:00:00Z", 6]]
    assert table([ast.Timechart(86400, count)])[1] == [["2026-12-20T00:00:00Z", 7]]
    assert table([ast.Timechart(1, count)])[1][0] == ["2026-12-20T09:58:00Z", 1] and len(table([ast.Timechart(1, count)])[1]) == 7
    assert table([ast.Timechart(60, count), ast.Where(B(">", C("count"), L(0))), ast.Head(2)])[1] == [
        ["2026-12-20T09:58:00Z", 1], ["2026-12-20T10:00:00Z", 1]]
    # multi-valued `by`, as in stats
    assert table([ast.Timechart(300, count, "tags")])[1] == [
        ["2026-12-20T10:05:00Z", "a", 2], ["2026-12-20T10:05:00Z", "b", 2], ["2026-12-20T10:05:00Z", "c", 1]]
    odd = [{"_time": "2026-12-20T10:00:00+02:00"}, {"_time": 1797760981}, {"_time": "garbage"}, {"x": 1}, {"_time": None},
           {"_time": "1970-01-01T00:00:00Z"}]
    assert table([ast.Timechart(600, count)], odd)[1] == [
        ["1970-01-01T00:00:00Z", 1], ["2026-12-20T08:00:00Z", 1], ["2026-12-20T10:00:00Z", 1]]
    for span in (0, -5, None, "5m", True):
        with pytest.raises(QueryError):
            run([ast.Timechart(span, count)])
    # timechart over a table that still has _time
    assert table([ast.Fields(("_time", "user")), ast.Timechart(3600, (A("dc", "user"),))])[1] == [
        ["2026-12-20T09:00:00Z", 0], ["2026-12-20T10:00:00Z", 3]]


# --------------------------------------------------------------------------- top and rare


def test_top_and_rare():
    assert table([ast.Top(10, ("action",))]) == (["action", "count", "percent"], [
        ["login", 4, 57.14], ["upload", 2, 28.57], ["delete", 1, 14.29]])
    assert table([ast.Top(2, ("action",))])[1] == [["login", 4, 57.14], ["upload", 2, 28.57]]
    assert table([ast.Top(2, ("action",), True)])[1] == [["delete", 1, 14.29], ["upload", 2, 28.57]]
    # percent is of the counted combinations: the event without a user is not counted
    assert table([ast.Top(10, ("user",))])[1] == [["alice", 3, 50.0], ["bob", 2, 33.33], ["carol", 1, 16.67]]
    # ties are broken by value ascending, numbers before strings
    assert table([ast.Top(10, ("status",))])[1] == [[200, 4, 57.14], [404, 1, 14.29], [500, 1, 14.29], ["n/a", 1, 14.29]]
    assert table([ast.Top(10, ("status",), True)])[1] == [[404, 1, 14.29], [500, 1, 14.29], ["n/a", 1, 14.29], [200, 4, 57.14]]
    columns, rows = table([ast.Top(4, ("user", "action"))])
    assert columns == ["user", "action", "count", "percent"]
    assert rows == [["alice", "delete", 1, 16.67], ["alice", "login", 1, 16.67], ["alice", "upload", 1, 16.67], ["bob", "login", 1, 16.67]]
    assert table([ast.Top(10, ("tags",))])[1] == [["a", 2, 40.0], ["b", 2, 40.0], ["c", 1, 20.0]]
    assert table([ast.Top(10, ("tags",), True)])[1] == [["c", 1, 20.0], ["a", 2, 40.0], ["b", 2, 40.0]]
    assert table([ast.Top(0, ("action",))])[1] == [] and table([ast.Top(10, ("nope",))])[1] == []
    assert table([ast.Top(1, ("action",)), ast.Eval("label", F("concat", (C("action"), L(":"), C("count"))))])[1] == [
        ["login", 4, 57.14, "login:4"]]
    assert table([ast.Stats((A("count"),), ("user", "action")), ast.Top(1, ("user",))])[1] == [["alice", 3, 50.0]]
    thirds = [{"k": "a"}, {"k": "b"}, {"k": "b"}]
    assert table([ast.Top(5, ("k",))], thirds)[1] == [["b", 2, 66.67], ["a", 1, 33.33]]
    with pytest.raises(QueryError):
        run([ast.Top(5, ())])


# --------------------------------------------------------------------------- empty input and errors

EVERY_AGG = (A("count"), A("count", "f"), A("dc", "f"), A("sum", "f"), A("avg", "f"), A("min", "f"), A("max", "f"),
             A("percentile", "f", "p", 95.0), A("stdev", "f"), A("var", "f"), A("mode", "f"), A("values", "f"),
             A("first", "f"), A("last", "f"), A("earliest"), A("latest"), A("count", alias="c", expr=C("f")),
             A("sum", alias="s", expr=C("f")), A("dc", "f", "combo", extra=("g",)))
LOOKUPS = {"t": [{"k": "1", "v": "one"}], "$t": [{"k": "1", "v": "one"}]}
EVENT_STAGES = [
    ast.Where(L(True)), ast.Head(3), ast.Tail(3), ast.Sort((ast.SortKey("f"), ast.SortKey("g", True))), ast.Dedup(("f",)),
    ast.Eval("x", L(1)), ast.Rex("f", "(?P<y>.)"), ast.Rename((("f", "g"),)), ast.Fields(("f",), True),
    ast.Lookup("t", "k"), ast.Lookup("t", "k", "f", ("v",)), ast.Join("left", ast.LookupTable("t"), "f", "k"),
    ast.Join("inner", ast.TableVar("t"), "f", "k", "p"), ast.Join("anti", ast.TableVar("t"), "f", "k"),
]


def test_empty_input_for_every_stage():
    for stage in EVENT_STAGES:
        result = run([stage], events=[], lookups=LOOKUPS)
        assert result.events == [] and not result.is_table and result.meta["matched"] == 0, stage
    columns, rows = table([ast.Stats(EVERY_AGG)], events=[])
    assert len(rows) == 1 and columns[0] == "count"  # exactly one row for no events
    assert rows[0] == [0, 0, 0] + [None] * 13 + [0, None, 0]  # counts are 0, everything else null
    assert table([ast.Stats(EVERY_AGG, ("f",))], events=[]) == (["f"] + [agg.alias for agg in EVERY_AGG], [])
    assert table([ast.Timechart(60, (A("count"),))], events=[]) == (["_time", "count"], [])
    assert table([ast.Timechart(60, (A("count"),), "f")], events=[]) == (["_time", "f", "count"], [])
    assert table([ast.Top(5, ("f", "g"))], events=[]) == (["f", "g", "count", "percent"], [])
    assert table([ast.Top(5, ("f",), True)], events=[]) == (["f", "count", "percent"], [])
    assert table([ast.Fields(("f", "g"))], events=[]) == (["f", "g"], [])
    # the same stages on an empty table
    expected_columns = {
        5: ["f", "x"], 6: ["f", "y"], 7: ["g"], 8: [], 9: ["f", "v"], 10: ["f", "v"], 11: ["f", "v"], 12: ["f", "p.v"], 13: ["f"],
    }
    for position, stage in enumerate(EVENT_STAGES):
        columns, rows = table([ast.Fields(("f",)), stage], events=[], lookups=LOOKUPS)
        assert rows == [] and columns == expected_columns.get(position, ["f"]), stage
    assert table([ast.Fields(("f",)), ast.Stats((A("count"), A("max", "f")))], events=[]) == (["count", "max_f"], [[0, None]])
    assert table([ast.Stats((A("count"),), ("f",)), ast.Timechart(60, (A("count"),))], events=[])[1] == []
    # a stage that empties the input mid-pipeline
    assert table([ast.Where(L(False)), ast.Stats((A("count"), A("sum", "bytes")))]) == (["count", "sum_bytes"], [[0, None]])
    assert run([ast.Where(L(False)), ast.Stats((A("count"),))]).meta["matched"] == 7


def test_errors():
    class Unknown:
        pass

    bad_stages = [
        [Unknown()], ["stats count"], [ast.Stats((A("frobnicate", "f"),))], [ast.Stats((A("sum"),))],
        [ast.Stats((A("avg"),), ("user",))], [ast.Stats(("count",))], [ast.Timechart(60, (A("nope", "f"),))],
        [ast.Where(ast.Var("x"))], [ast.Eval("x", ast.ToScalar(ast.TableVar("t")))], [ast.Where(F("nope", ()))],
        [ast.Where(ast.Match(ast.InSet("f", ast.TableVar("t"))))],
    ]
    for stages in bad_stages:
        with pytest.raises(QueryError):
            run(stages)
        with pytest.raises(QueryError):
            run(stages, events=[])  # errors do not depend on the data


def test_stats_over_200000_events_takes_seconds(capsys):
    events = [{"_time": "2026-12-20T%02d:%02d:%02d.000Z" % (i // 3600 % 24, i // 60 % 60, i % 60), "user": "user%d" % (i % 500),
               "action": ("login", "upload", "delete")[i % 3], "bytes": i % 1000, "ip": "198.51.100.%d" % (i % 250)}
              for i in range(200000)]
    started = time.perf_counter()
    columns, rows = table([ast.Stats((A("count"), A("sum", "bytes"), A("avg", "bytes"), A("dc", "ip"),
                                      A("percentile", "bytes", "p95", 95.0), A("latest")), ("user", "action"))], events)
    stats_seconds = time.perf_counter() - started
    assert len(rows) == 1500 and sum(row[2] for row in rows) == 200000
    assert sum(row[3] for row in rows) == sum(event["bytes"] for event in events)
    started = time.perf_counter()
    chart = table([ast.Timechart(300, (A("count"),), "action")], events)[1]
    chart_seconds = time.perf_counter() - started
    assert sum(row[2] for row in chart) == 200000 and len(chart) == 288 * 3
    top = table([ast.Top(3, ("user",))], events)[1]
    assert top == [["user0", 400, 0.2], ["user1", 400, 0.2], ["user10", 400, 0.2]]
    with capsys.disabled():
        print("\n[bench] stats by 2 fields, 6 aggregates, 200,000 events: %.2fs; timechart: %.2fs" % (stats_seconds, chart_seconds))
    assert stats_seconds < 30 and chart_seconds < 30


def test_property_grouping_agrees_with_a_naive_reference():
    """Random nested events: `stats count(), sum(n), dc(w) by k` against flatten-and-count."""
    import random
    from collections import defaultdict

    from trailgrep.core.flatten import flatten

    rng = random.Random(31337)
    words = ["a", "b", "c", "10", "9", 9, 10, 2.5, True, False]

    def value(depth):
        roll = rng.random()
        if depth < 2 and roll < 0.25:
            return {rng.choice(["k", "n", "w", "x"]): value(depth + 1) for _ in range(rng.randint(0, 3))}
        if depth < 2 and roll < 0.5:
            return [value(depth + 1) for _ in range(rng.randint(0, 3))]
        return rng.choice(words + [None])

    def canon(leaf):
        return "true" if leaf is True else "false" if leaf is False else leaf

    for field in ("k", "x.k", "k.x"):
        events = [{rng.choice(["k", "n", "w", "x"]): value(0) for _ in range(rng.randint(1, 4))} for _ in range(400)]
        count, total, distinct = defaultdict(int), defaultdict(int), defaultdict(set)
        for event in events:
            flat = flatten(event)
            for key in {canon(leaf) for leaf in flat.get(field, [])}:
                count[key] += 1
                for leaf in flat.get("n", []):
                    if isinstance(leaf, (int, float)) and not isinstance(leaf, bool):
                        total[key] += leaf
                    elif isinstance(leaf, str) and leaf.isdigit():
                        total[key] += int(leaf)
                distinct[key].update(canon(leaf) for leaf in flat.get("w", []))
        columns, rows = table([ast.Stats((A("count"), A("sum", "n"), A("dc", "w")), (field,))], events)
        got = {canon(row[0]): row[1:] for row in rows}
        assert len(got) == len(rows) == len(count) and len(rows) > 3, field
        for key, n in count.items():
            assert got[key][0] == n and (got[key][1] or 0) == total[key] and got[key][2] == len(distinct[key]), (field, key)
        assert [sort_key(row[0]) for row in rows] == sorted(sort_key(row[0]) for row in rows)
        top = table([ast.Top(100, (field,))], events)[1]
        assert {canon(row[0]): row[1] for row in top} == dict(count)
        assert [row[1] for row in top] == sorted((row[1] for row in top), reverse=True)
        assert sum(row[2] for row in top) == pytest.approx(100.0, abs=0.1)


# --------------------------------------------------------------------------- timestamps: by instant, one spelling

# Newest first. The `_time`s have mixed precisions, as the engine hands them back; `at` holds the same
# instants in other spellings, as a source may write them.
MIXED = [
    {"_time": "2026-12-24T10:00:06Z", "at": "2026-12-24T15:30:06.000+05:30", "user": "carol"},
    {"_time": "2026-12-24T10:00:05.51Z", "at": "2026-12-24T10:00:05.510Z", "user": "alice"},
    {"_time": "2026-12-24T10:00:05.5Z", "at": "2026-12-24T05:00:05.5-05:00", "user": "bob"},
    {"_time": "2026-12-24T10:00:05Z", "at": "2026-12-24T10:00:05.000Z", "user": "alice"},
    {"_time": "2026-12-24T10:00:04.999Z", "at": "2026-12-24t10:00:04.999z", "user": "bob"},
]


def test_min_max_over_timestamps_compare_instants():
    assert max(event["_time"] for event in MIXED[1:]) == "2026-12-24T10:00:05Z"     # as text: wrong
    row = one_row(A("min", "_time"), A("max", "_time"), A("min", "at"), A("max", "at"), events=MIXED[1:])
    assert row == {"min__time": "2026-12-24T10:00:04.999Z", "max__time": "2026-12-24T10:00:05.51Z",
                   "min_at": "2026-12-24T10:00:04.999Z", "max_at": "2026-12-24T10:00:05.51Z"}   # the engine's spelling
    columns, rows = table([ast.Stats((A("min", "_time"), A("max", "at")), ("user",))], MIXED)
    assert rows == [["alice", "2026-12-24T10:00:05Z", "2026-12-24T10:00:05.51Z"],
                    ["bob", "2026-12-24T10:00:04.999Z", "2026-12-24T10:00:05.5Z"],
                    ["carol", "2026-12-24T10:00:06Z", "2026-12-24T10:00:06Z"]]
    # through an expression, and over a multi-valued field
    assert one_row(A("max", alias="m", expr=C("at")), events=MIXED[1:]) == {"m": "2026-12-24T10:00:05.51Z"}
    many = [{"seen": ["2026-12-24T10:00:05.51Z", "2026-12-24T10:00:05Z"]}, {"seen": "2026-12-24T12:00:05.2+02:00"}]
    assert one_row(A("min", "seen"), A("max", "seen"), events=many) == {
        "min_seen": "2026-12-24T10:00:05Z", "max_seen": "2026-12-24T10:00:05.51Z"}
    # a year the engine cannot hold is the instant it wraps to there, not the largest text
    wrapped = [{"at": "9999-12-31T23:59:59Z"}, {"at": "2026-12-24T10:00:00Z"}, {"at": "0001-01-01T00:00:00Z"}]
    assert one_row(A("min", "at"), A("max", "at"), events=wrapped) == {
        "min_at": "1754-08-30T22:43:41.128654848Z", "max_at": "2026-12-24T10:00:00Z"}
    # one value that is not a timestamp: string form order, values as they are
    mixed = [{"at": "2026-12-24T10:00:05.510Z"}, {"at": "2026-12-24T10:00:05Z"}, {"at": "2026-12-24"}]
    assert one_row(A("min", "at"), A("max", "at"), events=mixed) == {"min_at": "2026-12-24", "max_at": "2026-12-24T10:00:05Z"}
    assert one_row(A("min", "at"), events=[{"at": "2026-12-24T10:00:05.510Z"}, {"at": 5}]) == {"min_at": "2026-12-24T10:00:05.510Z"}
    assert one_row(A("max", "at"), events=[{"at": 5}, {"at": "2026-12-24T10:00:05.510Z"}]) == {"max_at": "5"}
    assert one_row(A("min", "at"), A("max", "at"), events=[{"x": 1}]) == {"min_at": None, "max_at": None}


def test_earliest_latest_compare_instants_and_print_the_trimmed_form():
    row = one_row(A("earliest"), A("latest"), A("first", "user"), A("last", "user"), events=MIXED[1:])
    assert row == {"earliest": "2026-12-24T10:00:04.999Z", "latest": "2026-12-24T10:00:05.51Z",
                   "first_user": "bob", "last_user": "alice"}
    columns, rows = table([ast.Stats((A("earliest"), A("latest")), ("user",))], MIXED)
    assert rows == [["alice", "2026-12-24T10:00:05Z", "2026-12-24T10:00:05.51Z"],
                    ["bob", "2026-12-24T10:00:04.999Z", "2026-12-24T10:00:05.5Z"],
                    ["carol", "2026-12-24T10:00:06Z", "2026-12-24T10:00:06Z"]]
    # other spellings of `_time`: the instant decides, the answer has one spelling
    written = [{"_time": "2026-12-24T15:30:00.000+05:30"}, {"_time": "2026-12-24T10:00:00.250Z"},
               {"_time": "2026-12-24T09:59:59.900000Z"}]
    assert one_row(A("earliest"), A("latest"), events=written) == {
        "earliest": "2026-12-24T09:59:59.9Z", "latest": "2026-12-24T10:00:00.25Z"}
    # earliest() and min(_time) agree, and so do latest() and max(_time)
    row = one_row(A("earliest"), A("min", "_time"), A("latest"), A("max", "_time"), events=MIXED)
    assert row["earliest"] == row["min__time"] and row["latest"] == row["max__time"] == "2026-12-24T10:00:06Z"


def test_sort_and_group_order_put_timestamps_in_instant_order():
    in_order = ["2026-12-24T10:00:04.999Z", "2026-12-24T10:00:05Z", "2026-12-24T10:00:05.5Z",
                "2026-12-24T10:00:05.51Z", "2026-12-24T10:00:06Z"]
    assert sorted(in_order) != in_order
    assert [e["_time"] for e in run([ast.Sort((ast.SortKey("_time", False),))], MIXED).events] == in_order
    assert [e["_time"] for e in run([ast.Sort((ast.SortKey("_time", True),))], MIXED).events] == in_order[::-1]
    by_at = run([ast.Sort((ast.SortKey("at", False),))], MIXED).events
    assert [e["_time"] for e in by_at] == in_order and by_at[0]["at"] == "2026-12-24t10:00:04.999z"   # values untouched
    assert table([ast.Stats((A("count"),), ("_time",))], MIXED)[1] == [[stamp, 1] for stamp in in_order]
    assert one_row(A("values", "_time"), events=MIXED) == {"values__time": in_order}
    assert sort_key("2026-12-24T10:00:05Z") < sort_key("2026-12-24T10:00:05.51Z") < sort_key("zebra")
    assert sort_key(7) < sort_key("2026-12-24T10:00:05Z") and sort_key("2026-12-24") == (1, "2026-12-24")


def test_where_in_a_pipeline_compares_timestamps_as_instants():
    def kept(expr, events=MIXED):
        return [event["_time"] for event in run([ast.Where(expr)], events).events]

    t = C("_time")
    assert kept(B("==", t, L("2026-12-24T10:00:05.000Z"))) == ["2026-12-24T10:00:05Z"]
    assert kept(B("==", t, L("2026-12-24T15:30:05.51+05:30"))) == ["2026-12-24T10:00:05.51Z"]
    assert kept(B("!=", t, L("2026-12-24T10:00:05.000Z"))) == [
        "2026-12-24T10:00:06Z", "2026-12-24T10:00:05.51Z", "2026-12-24T10:00:05.5Z", "2026-12-24T10:00:04.999Z"]
    assert kept(F("in", (t, L("2026-12-24T10:00:06.0Z"), L("2026-12-24T10:00:04.999000Z")))) == [
        "2026-12-24T10:00:06Z", "2026-12-24T10:00:04.999Z"]
    assert kept(B(">", t, L("2026-12-24T10:00:05Z"))) == [
        "2026-12-24T10:00:06Z", "2026-12-24T10:00:05.51Z", "2026-12-24T10:00:05.5Z"]
    assert kept(B("<=", t, L("2026-12-24T10:00:05.000Z"))) == ["2026-12-24T10:00:05Z", "2026-12-24T10:00:04.999Z"]
    assert kept(B("==", t, C("at"))) == [event["_time"] for event in MIXED]         # two columns, two spellings
    # after stats: a time made by a stage equals the same instant written any way
    stages = [ast.Stats((A("latest", alias="last"),), ("user",)),
              ast.Where(B("==", C("last"), L("2026-12-24T10:00:05.510Z")))]
    assert table(stages, MIXED)[1] == [["alice", "2026-12-24T10:00:05.51Z"]]


def test_every_time_a_stage_makes_is_already_in_the_spelling_of_a_result():
    """`execute` ends with a pass that puts the times of a result in the engine's spelling.
    What `run_stages` makes is in that spelling already, so the pass changes nothing."""
    execute = pytest.importorskip("trailgrep.query.execute")
    last_pass = getattr(execute, "_as_engine_time", None)
    from trailgrep.core.flatten import stored_date
    events = EVENTS + MIXED                 # `...:SS.000Z` as ingest writes it, and the engine's own forms
    bucket = F("time_bucket", (C("_time"), L("5m")))
    pipelines = [
        [ast.Stats((A("earliest"), A("latest"), A("min", "_time"), A("max", "_time")))],
        [ast.Stats((A("earliest"), A("latest"), A("min", "_time"), A("max", "_time")), ("user",))],
        [ast.Timechart(300, (A("count"),))], [ast.Timechart(0.25, (A("count"),), "user")],
        [ast.Eval("bucket", bucket), ast.Stats((A("count"),), ("bucket",))],
        [ast.Eval("bucket", F("time_bucket", (C("_time"), L("10ms")))), ast.Fields(("bucket",))],
    ]
    seen = 0
    for stages in pipelines:
        for row in table(stages, events)[1]:
            for cell in row:
                if isinstance(cell, str) and cell[:2] == "20":
                    assert stored_date(cell) == cell, (stages, cell)
                    assert last_pass is None or last_pass(cell) == cell, (stages, cell)
                    seen += 1
    assert seen > 40
    assert table([ast.Timechart(0.25, (A("count"),))], MIXED)[1] == [
        ["2026-12-24T10:00:04.75Z", 1], ["2026-12-24T10:00:05Z", 1], ["2026-12-24T10:00:05.5Z", 2],
        ["2026-12-24T10:00:06Z", 1]]
