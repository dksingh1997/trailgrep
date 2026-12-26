"""Pipeline stages in both spellings, aggregates and their default names (spec 3, 7.1, 7.4, 7.5)."""

import pytest

from trailgrep.query import ast as A
from trailgrep.query.errors import QueryError
from trailgrep.query.parser import AGG_FUNCTIONS, parse


def stages(text):
    query = parse("| " + text)
    assert query.filter == A.MatchAll()
    return query.stages


def one(text):
    found = stages(text)
    assert len(found) == 1, found
    return found[0]


def err(text):
    with pytest.raises(QueryError) as caught:
        parse(text)
    return caught.value


def agg(func, field=None, alias=None, arg=None, extra=(), expr=None):
    return A.Agg(func, field, arg, alias, extra, expr)


def sub(text):
    return A.Subquery(parse(text))


COUNT = agg("count", alias="count")
T = A.Term
V = A.Value

# --------------------------------------------------------------------------- every stage, both spellings


@pytest.mark.parametrize("text, expected", [
    # stats
    ("stats count()", A.Stats((COUNT,))),
    ("stats count() as n", A.Stats((agg("count", alias="n"),))),
    ("stats count() as n, dc(ip) as ips by user, host",
     A.Stats((agg("count", alias="n"), agg("dc", "ip", "ips")), ("user", "host"))),
    ("stats sum(bytes) by http.user-agent", A.Stats((agg("sum", "bytes", "sum_bytes"),),
                                                    ("http.user-agent",))),
    ("stats(count() by x)", A.Stats((COUNT,), ("x",))),
    ("stats(count() as n, max(t))", A.Stats((agg("count", alias="n"), agg("max", "t", "max_t")))),
    ("STATS Count() AS n BY x", A.Stats((agg("count", alias="n"),), ("x",))),
    ("stats count() as `odd name` by `odd field`",
     A.Stats((agg("count", alias="odd name"),), ("odd field",))),
    # count
    ("count", A.Stats((COUNT,))),
    ("count()", A.Stats((COUNT,))),
    ("count by f", A.Stats((COUNT,), ("f",))),
    ("count() by f, g", A.Stats((COUNT,), ("f", "g"))),
    ("count f", A.Stats((agg("count", "f", "count_f"),))),
    ("count(f) as n by g", A.Stats((agg("count", "f", "n"),), ("g",))),
    ("count as n", A.Stats((agg("count", alias="n"),))),
    ("COUNT", A.Stats((COUNT,))),
    # timechart
    ("timechart span=5m count()", A.Timechart(300, (COUNT,))),
    ("timechart span=1h sum(bytes) as b, avg(x) by host",
     A.Timechart(3600, (agg("sum", "bytes", "b"), agg("avg", "x", "avg_x")), "host")),
    ("timechart span=30s count()", A.Timechart(30, (COUNT,))),
    ("timechart span=1d count()", A.Timechart(86400, (COUNT,))),
    ("timechart span=2w count()", A.Timechart(1209600, (COUNT,))),
    ("timechart span = 15m count() by `a b`", A.Timechart(900, (COUNT,), "a b")),
    ("timechart(span=5m, count() by host)", A.Timechart(300, (COUNT,), "host")),
    ("timechart(span=5m count())", A.Timechart(300, (COUNT,))),
    ("TIMECHART SPAN=5m count()", A.Timechart(300, (COUNT,))),
    # top and rare
    ("top f", A.Top(10, ("f",))),
    ("top 5 f", A.Top(5, ("f",))),
    ("top 5 f, g.h", A.Top(5, ("f", "g.h"))),
    ("top(5, f)", A.Top(5, ("f",))),
    ("top(f, g)", A.Top(10, ("f", "g"))),
    ("rare f", A.Top(10, ("f",), True)),
    ("rare 3 f, g", A.Top(3, ("f", "g"), True)),
    ("rare(3, f)", A.Top(3, ("f",), True)),
    # sort
    ("sort a", A.Sort((A.SortKey("a"),))),
    ("sort -a", A.Sort((A.SortKey("a", True),))),
    ("sort -a, b, -c.d", A.Sort((A.SortKey("a", True), A.SortKey("b"), A.SortKey("c.d", True)))),
    ("sort - a", A.Sort((A.SortKey("a", True),))),
    ("sort +a", A.Sort((A.SortKey("a"),))),
    ("sort a desc, b asc", A.Sort((A.SortKey("a", True), A.SortKey("b")))),
    ("sort(-n)", A.Sort((A.SortKey("n", True),))),
    ("sort(a, -b)", A.Sort((A.SortKey("a"), A.SortKey("b", True)))),
    ("sort -`odd name`", A.Sort((A.SortKey("odd name", True),))),
    ("sort a-b", A.Sort((A.SortKey("a-b"),))),
    # head, limit, tail
    ("head 20", A.Head(20)),
    ("limit 20", A.Head(20)),
    ("tail 5", A.Tail(5)),
    ("head(10)", A.Head(10)),
    ("limit(3)", A.Head(3)),
    ("tail(2)", A.Tail(2)),
    ("head 0", A.Head(0)),
    ("head", A.Head(10)),
    ("tail", A.Tail(10)),
    ("head()", A.Head(10)),
    ("HEAD 5", A.Head(5)),
    # fields and table
    ("fields a, b", A.Fields(("a", "b"))),
    ("table a, b", A.Fields(("a", "b"))),
    ("fields - a, b", A.Fields(("a", "b"), True)),
    ("fields -a", A.Fields(("a",), True)),
    ("fields + a", A.Fields(("a",))),
    ("fields(a, b)", A.Fields(("a", "b"))),
    ("table(a, b)", A.Fields(("a", "b"))),
    ("fields(- a, b)", A.Fields(("a", "b"), True)),
    ("fields userIdentity.arn, `odd name`, x-y", A.Fields(("userIdentity.arn", "odd name", "x-y"))),
    # rename
    ("rename a as b", A.Rename((("a", "b"),))),
    ("rename a as b, c.d AS `e f`", A.Rename((("a", "b"), ("c.d", "e f")))),
    ("rename(a as b)", A.Rename((("a", "b"),))),
    # where
    ("where n > 5", A.Where(A.Binary(">", A.Col("n"), A.Lit(5)))),
    ("where(n > 5)", A.Where(A.Binary(">", A.Col("n"), A.Lit(5)))),
    ("WHERE n > 5", A.Where(A.Binary(">", A.Col("n"), A.Lit(5)))),
    ("where (a > 1) and (b < 2)", A.Where(A.Binary(
        "and", A.Binary(">", A.Col("a"), A.Lit(1)), A.Binary("<", A.Col("b"), A.Lit(2))))),
    ("where (a + b) * c", A.Where(A.Binary(
        "*", A.Binary("+", A.Col("a"), A.Col("b")), A.Col("c")))),
    ("where ((a))", A.Where(A.Col("a"))),
    # eval
    ("eval x = 1", A.Eval("x", A.Lit(1))),
    ("eval(x = 1)", A.Eval("x", A.Lit(1))),
    ("eval a.b = c + 1", A.Eval("a.b", A.Binary("+", A.Col("c"), A.Lit(1)))),
    ("eval x=y==z", A.Eval("x", A.Binary("==", A.Col("y"), A.Col("z")))),
    ("eval `odd name` = 1", A.Eval("odd name", A.Lit(1))),
    # dedup
    ("dedup f", A.Dedup(("f",))),
    ("dedup f, g.h", A.Dedup(("f", "g.h"))),
    ("dedup(f, g)", A.Dedup(("f", "g"))),
    # lookup
    ("lookup tor ip", A.Lookup("tor", "ip")),
    ("lookup tor ip as src", A.Lookup("tor", "ip", "src")),
    ("lookup tor ip as src output a, b", A.Lookup("tor", "ip", "src", ("a", "b"))),
    ("lookup tor ip output a", A.Lookup("tor", "ip", None, ("a",))),
    ("lookup \"my table\" ip", A.Lookup("my table", "ip")),
    ("lookup asset-inventory host.name AS h OUTPUT owner",
     A.Lookup("asset-inventory", "host.name", "h", ("owner",))),
    ("lookup(tor ip as src output a, b)", A.Lookup("tor", "ip", "src", ("a", "b"))),
    ("lookup(tor, ip)", A.Lookup("tor", "ip")),
    # rex
    ("rex msg \"user=(?P<user>\\w+)\"", A.Rex("msg", "user=(?P<user>\\w+)")),
    ("rex msg \"user=(?<user>\\w+) ip=(?<ip>\\S+)\"", A.Rex("msg", "user=(?<user>\\w+) ip=(?<ip>\\S+)")),
    ("rex(msg, \"(?P<a>x)\")", A.Rex("msg", "(?P<a>x)")),
    ("rex(msg \"(?P<a>x)\")", A.Rex("msg", "(?P<a>x)")),
    ("rex field=msg \"(?P<a>x)\"", A.Rex("msg", "(?P<a>x)")),
    ("rex a.b r\"(?P<n>\\d+)\"", A.Rex("a.b", "(?P<n>\\d+)")),
    ("rex msg /(?<a>x\\/y)/", A.Rex("msg", "(?<a>x/y)")),
    ("rex msg /(?<a>x)/i", A.Rex("msg", "(?i)(?<a>x)")),
    # groupbycount
    ("groupbycount f", (A.Stats((COUNT,), ("f",)), A.Sort((A.SortKey("count", True),)))),
    ("groupbycount f, g", (A.Stats((COUNT,), ("f", "g")), A.Sort((A.SortKey("count", True),)))),
    ("groupbycount(f, g)", (A.Stats((COUNT,), ("f", "g")), A.Sort((A.SortKey("count", True),)))),
])
def test_stage(text, expected):
    if isinstance(expected, tuple):
        assert stages(text) == expected
    else:
        assert one(text) == expected


def test_eval_with_several_assignments_is_several_stages():
    assert stages("eval a = 1, b = 2") == (A.Eval("a", A.Lit(1)), A.Eval("b", A.Lit(2)))
    assert stages("eval(a = 1, b = a + 1, c = if(b > 1, 'x', 'y'))") == (
        A.Eval("a", A.Lit(1)),
        A.Eval("b", A.Binary("+", A.Col("a"), A.Lit(1))),
        A.Eval("c", A.Call("if", (A.Binary(">", A.Col("b"), A.Lit(1)), A.Lit("x"), A.Lit("y")))),
    )


@pytest.mark.parametrize("text, expected", [
    ("join {{ a=b }} on k", A.Join("left", sub("a=b"), "k", "k")),
    ("join type=left {{ a=b }} on k", A.Join("left", sub("a=b"), "k", "k")),
    ("join type=inner {{ a=b | fields k, v }} on k", A.Join("inner", sub("a=b | fields k, v"), "k", "k")),
    ("join type=anti lookuptable(\"denylist\") on src = ip",
     A.Join("anti", A.LookupTable("denylist"), "src", "ip")),
    ("join type=inner lookuptable(\"assets\", \"host\") on h == host prefix asset",
     A.Join("inner", A.LookupTable("assets", "host"), "h", "host", "asset")),
    ("join {{ x }} on a.b = c.d prefix \"p q\"", A.Join("left", sub("x"), "a.b", "c.d", "p q")),
    ("join {{ x }} on k prefix p", A.Join("left", sub("x"), "k", "k", "p")),
    ("JOIN TYPE=INNER {{ x }} ON k PREFIX p", A.Join("inner", sub("x"), "k", "k", "p")),
    ("join(type=inner, {{ x }} on k)", A.Join("inner", sub("x"), "k", "k")),
    ("join({{ x }} on k = j)", A.Join("left", sub("x"), "k", "j")),
    # spec 7.1: lookup(<table>, left, right, "p" as right) is a left join
    ("lookup({{ x }}, left, right, \"p\" as right)", A.Join("left", sub("x"), "left", "right", "p")),
    ("lookup(lookuptable(\"assets\"), host, name, \"asset\" as name)",
     A.Join("left", A.LookupTable("assets"), "host", "name", "asset")),
    ("lookup(lookuptable.read(\"assets\"), host, name)",
     A.Join("left", A.LookupTable("assets"), "host", "name")),
    ("lookup(assets, host, name, p)", A.Join("left", A.LookupTable("assets"), "host", "name", "p")),
    ("lookup({{ x }}, k)", A.Join("left", sub("x"), "k", "k")),
])
def test_join(text, expected):
    assert one(text) == expected


def test_join_with_a_let_table():
    query = parse("let t = {{ x }}; * | join type=anti $t on k | lookup($t, a, b, \"p\" as b)")
    assert query.stages == (
        A.Join("anti", A.TableVar("t"), "k", "k"),
        A.Join("left", A.TableVar("t"), "a", "b", "p"),
    )


@pytest.mark.parametrize("text, expected", [
    # spec 7.1: one aggregate written as a stage, each with an optional `by`
    ("sum f", A.Stats((agg("sum", "f", "sum_f"),))),
    ("sum f by g", A.Stats((agg("sum", "f", "sum_f"),), ("g",))),
    ("avg f", A.Stats((agg("avg", "f", "avg_f"),))),
    ("avg f by g, h", A.Stats((agg("avg", "f", "avg_f"),), ("g", "h"))),
    ("min f", A.Stats((agg("min", "f", "min_f"),))),
    ("min f by g", A.Stats((agg("min", "f", "min_f"),), ("g",))),
    ("max f", A.Stats((agg("max", "f", "max_f"),))),
    ("max f by g", A.Stats((agg("max", "f", "max_f"),), ("g",))),
    ("dc f", A.Stats((agg("dc", "f", "dc_f"),))),
    ("dc f by g", A.Stats((agg("dc", "f", "dc_f"),), ("g",))),
    ("countdistinct f, g", A.Stats((agg("dc", "f", "dc_f_g", extra=("g",)),))),
    ("countdistinct f, g by h", A.Stats((agg("dc", "f", "dc_f_g", extra=("g",)),), ("h",))),
    ("distinct_count f", A.Stats((agg("dc", "f", "dc_f"),))),
    ("percentile 95, f", A.Stats((agg("percentile", "f", "p95_f", 95.0),))),
    ("percentile 95, f by g", A.Stats((agg("percentile", "f", "p95_f", 95.0),), ("g",))),
    ("percentile 99.9 f", A.Stats((agg("percentile", "f", "p99.9_f", 99.9),))),
    ("percentile f, 50", A.Stats((agg("percentile", "f", "p50_f", 50.0),))),
    ("stdev f", A.Stats((agg("stdev", "f", "stdev_f"),))),
    ("stdev f by g", A.Stats((agg("stdev", "f", "stdev_f"),), ("g",))),
    ("var f", A.Stats((agg("var", "f", "var_f"),))),
    ("var f by g", A.Stats((agg("var", "f", "var_f"),), ("g",))),
    ("median f", A.Stats((agg("percentile", "f", "median_f", 50.0),))),
    ("mode f by g", A.Stats((agg("mode", "f", "mode_f"),), ("g",))),
    ("sum bytes-out as total by http.user-agent",
     A.Stats((agg("sum", "bytes-out", "total"),), ("http.user-agent",))),
    # with brackets they are a stats body
    ("sum(f)", A.Stats((agg("sum", "f", "sum_f"),))),
    ("sum(f) as total by g", A.Stats((agg("sum", "f", "total"),), ("g",))),
    ("sum(a), avg(b) by g", A.Stats((agg("sum", "a", "sum_a"), agg("avg", "b", "avg_b")), ("g",))),
    ("countdistinct(f, g) by h", A.Stats((agg("dc", "f", "dc_f_g", extra=("g",)),), ("h",))),
    ("percentile(95, f) by g", A.Stats((agg("percentile", "f", "p95_f", 95.0),), ("g",))),
    ("max (f)", A.Stats((agg("max", "f", "max_f"),))),
    # and the call form of the bracket-less spelling works too
    ("sum(f by g)", A.Stats((agg("sum", "f", "sum_f"),), ("g",))),
    ("count(by f)", A.Stats((COUNT,), ("f",))),
    ("dc(f, g by h)", A.Stats((agg("dc", "f", "dc_f_g", extra=("g",)),), ("h",))),
    ("percentile(f, 95 by g)", A.Stats((agg("percentile", "f", "p95_f", 95.0),), ("g",))),
    ("avg(f as mean)", A.Stats((agg("avg", "f", "mean"),))),
    ("SUM f BY g", A.Stats((agg("sum", "f", "sum_f"),), ("g",))),
])
def test_aggregate_shorthand_stages(text, expected):
    assert one(text) == expected


# --------------------------------------------------------------------------- aggregates


@pytest.mark.parametrize("text, expected", [
    # spec 3: every aggregate and its default column name
    ("count()", COUNT),
    ("count(f)", agg("count", "f", "count_f")),
    ("count(*)", COUNT),
    ("dc(f)", agg("dc", "f", "dc_f")),
    ("dc(sourceIPAddress)", agg("dc", "sourceIPAddress", "dc_sourceIPAddress")),
    ("sum(bytes)", agg("sum", "bytes", "sum_bytes")),
    ("avg(f)", agg("avg", "f", "avg_f")),
    ("min(f)", agg("min", "f", "min_f")),
    ("max(f)", agg("max", "f", "max_f")),
    ("p50(f)", agg("percentile", "f", "p50_f", 50.0)),
    ("p90(f)", agg("percentile", "f", "p90_f", 90.0)),
    ("p95(elapsed_ms)", agg("percentile", "elapsed_ms", "p95_elapsed_ms", 95.0)),
    ("p99(f)", agg("percentile", "f", "p99_f", 99.0)),
    ("p75(f)", agg("percentile", "f", "p75_f", 75.0)),
    ("percentile(f, 95)", agg("percentile", "f", "p95_f", 95.0)),
    ("percentile(f, 99.9)", agg("percentile", "f", "p99.9_f", 99.9)),
    ("percentile(f, 0)", agg("percentile", "f", "p0_f", 0.0)),
    ("percentile(f, 100)", agg("percentile", "f", "p100_f", 100.0)),
    ("values(f)", agg("values", "f", "values_f")),
    ("first(f)", agg("first", "f", "first_f")),
    ("last(f)", agg("last", "f", "last_f")),
    ("earliest()", agg("earliest", alias="earliest")),
    ("latest()", agg("latest", alias="latest")),
    # dots are kept in default names
    ("sum(a.b.c)", agg("sum", "a.b.c", "sum_a.b.c")),
    ("avg(`odd name`)", agg("avg", "odd name", "avg_odd name")),
    ("max(@timestamp)", agg("max", "@timestamp", "max_@timestamp")),
    # spec 7.5
    ("stdev(f)", agg("stdev", "f", "stdev_f")),
    ("var(f)", agg("var", "f", "var_f")),
    ("mode(f)", agg("mode", "f", "mode_f")),
    ("dc(f, g, h)", agg("dc", "f", "dc_f_g_h", extra=("g", "h"))),
    ("median(f)", agg("percentile", "f", "median_f", 50.0)),
    # spec 7.1 spellings
    ("countdistinct(f)", agg("dc", "f", "dc_f")),
    ("countdistinct(f, g)", agg("dc", "f", "dc_f_g", extra=("g",))),
    ("distinct_count(f)", agg("dc", "f", "dc_f")),
    ("percentile(95, f)", agg("percentile", "f", "p95_f", 95.0)),
    ("PERCENTILE(95, f)", agg("percentile", "f", "p95_f", 95.0)),
    ("Sum(f)", agg("sum", "f", "sum_f")),
    # an explicit name wins
    ("sum(f) as total", agg("sum", "f", "total")),
    ("p95(f) AS slow", agg("percentile", "f", "slow", 95.0)),
    ("dc(f, g) as pairs", agg("dc", "f", "pairs", extra=("g",))),
    # expression arguments (spec 7.5)
    ("sum(bytes_out / 1024)", agg("sum", alias="sum_expr", expr=A.Binary(
        "/", A.Col("bytes_out"), A.Lit(1024)))),
    ("count(status >= 500)", agg("count", alias="count_expr", expr=A.Binary(
        ">=", A.Col("status"), A.Lit(500)))),
    ("avg(len(userAgent))", agg("avg", alias="avg_expr", expr=A.Call("len", (A.Col("userAgent"),)))),
    ("p95(end - start)", agg("percentile", alias="p95_expr", arg=95.0, expr=A.Binary(
        "-", A.Col("end"), A.Col("start")))),
    ("percentile(a * 2, 90)", agg("percentile", alias="p90_expr", arg=90.0, expr=A.Binary(
        "*", A.Col("a"), A.Lit(2)))),
    ("count(method:(POST PUT))", agg("count", alias="count_expr", expr=A.Match(A.Or((
        T("method", ":", V("POST")), T("method", ":", V("PUT"))))))),
    ("dc(lower(user))", agg("dc", alias="dc_expr", expr=A.Call("lower", (A.Col("user"),)))),
    ("count(1)", agg("count", alias="count_expr", expr=A.Lit(1))),
    ("sum(a) as x", agg("sum", "a", "x")),
    ("max((f))", agg("max", "f", "max_f")),
])
def test_aggregate(text, expected):
    assert one("stats " + text) == A.Stats((expected,))


def test_repeated_expression_aggregates_are_numbered():
    stage = one("stats sum(a / 2), sum(b / 2), avg(c + 1), sum(d * 2), count(e > 1), sum(f)")
    assert [item.alias for item in stage.aggs] == [
        "sum_expr", "sum_expr2", "avg_expr", "sum_expr3", "count_expr", "sum_f"]
    # an explicit name that takes a default name pushes the numbering on
    stage = one("stats sum(a) as sum_expr, sum(b / 2), sum(c / 2) as other, sum(d / 2)")
    assert [item.alias for item in stage.aggs] == ["sum_expr", "sum_expr2", "other", "sum_expr3"]


def test_aggregate_names_are_complete():
    assert AGG_FUNCTIONS == frozenset([
        "count", "dc", "sum", "avg", "min", "max", "percentile", "stdev", "var", "mode",
        "values", "first", "last", "earliest", "latest"])
    for name in sorted(AGG_FUNCTIONS - {"count", "earliest", "latest", "percentile"}):
        assert one("stats %s(f)" % name).aggs[0] == agg(name, "f", "%s_f" % name)


def test_stages_chain_and_stop_at_subquery_end():
    query = parse("a | stats count() by f | where count > 1 | sort -count | head 3 | fields f")
    assert [type(stage).__name__ for stage in query.stages] == [
        "Stats", "Where", "Sort", "Head", "Fields"]
    query = parse("f in {{ a | top 3 g }} | tail 2")
    assert query.filter.table.query.stages == (A.Top(3, ("g",)),)
    assert query.stages == (A.Tail(2),)
    assert parse("a|head 1|tail 1").stages == (A.Head(1), A.Tail(1))
    assert parse("a\n|\nhead\n1\n").stages == (A.Head(1),)


# --------------------------------------------------------------------------- errors


@pytest.mark.parametrize("text, position, fragment", [
    ("a | head x", 9, "expected a whole number after `head`, found `x`"),
    ("a | head 2.5", 9, "expected a whole number after `head`, found `2.5`"),
    ("a | head -1", 9, "expected a whole number after `head`"),
    ("a | head 5 6", 11, "expected `|` or the end of the query after the `head` stage, found `6`"),
    ("a | tail five", 9, "expected a whole number after `tail`"),
    ("a | head(5", 10, "expected `)` to close `head(`"),
    ("a | head(x)", 9, "expected a whole number after `head`, found `x`"),
    ("a | top", 7, "expected a field name after `top`, found the end of the query"),
    ("a | top 0 f", 8, "`top` needs a number of at least 1"),
    ("a | top 5", 9, "expected a field name after `top`"),
    ("a | rare 5 f,", 13, "expected a field name after `rare`"),
    ("a | sort", 8, "expected a column name after `sort`, found the end of the query"),
    ("a | sort -", 10, "expected a column name after `sort`"),
    ("a | sort a,", 11, "expected a column name after `sort`"),
    ("a | sort a b", 11, "expected `|` or the end of the query after the `sort` stage, found `b`"),
    ("a | fields x y", 13, "found `y`; separate the items of a list with commas"),
    ("a | stats count() by x y", 23, "separate the items of a list with commas"),
    ("a | where s in (1, 2)", 12, "found `in`; in an expression write in(x, a, b)"),
    ("a | fields", 10, "expected a column name after `fields`"),
    ("a | table - a", 10, "expected a column name after `table`, found `-`"),
    ("a | rename a b", 13, "expected `as` after `rename a`, found `b`"),
    ("a | rename a as", 15, "expected the new column name after `as`"),
    ("a | dedup", 9, "expected a field name after `dedup`"),
    ("a | where", 9, "expected a value"),
    ("a | where a b", 12, "expected `|` or the end of the query after the `where` stage, found `b`"),
    ("a | eval x", 10, "expected `=` after `eval x`, found the end of the query"),
    ("a | eval = 1", 9, "expected a column name after `eval`, found `=`"),
    ("a | eval x == 1", 11, "expected `=` after `eval x`, found `==`"),
    ("a | eval x = 1,", 15, "expected a column name after `eval`"),
    ("a | eval(x = 1) y", 16, "expected `|` or the end of the query after the `eval` stage"),
    ("a | stats", 9, "expected an aggregate such as count() or sum(bytes)"),
    ("a | stats count", 15, "expected `(` after `count`, found the end of the query"),
    ("a | stats count() by", 20, "expected a field name after `by`"),
    ("a | stats count(), ", 19, "expected an aggregate"),
    ("a | stats foo(x)", 10, "unknown aggregate `foo`"),
    ("a | stats cnt()", 10, "unknown aggregate `cnt`; did you mean `count`?"),
    ("a | stats sum()", 10, "`sum` takes one argument, found 0"),
    ("a | stats sum(a, b)", 10, "`sum` takes one argument, found 2"),
    ("a | stats count(a, b)", 19, "`count` takes at most one argument"),
    ("a | stats dc()", 10, "`dc` needs a field"),
    ("a | stats dc(a, b + 1)", 16, "each argument must be a field name"),
    ("a | stats earliest(a)", 19, "`earliest()` takes no argument"),
    ("a | stats latest(a)", 17, "`latest()` takes no argument"),
    ("a | stats percentile(a)", 10, "`percentile` takes a field and a percentile number"),
    ("a | stats percentile(a, b)", 10, "`percentile` takes a field and a percentile number"),
    ("a | stats percentile(5, 95)", 10, "`percentile` takes a field and a percentile number"),
    ("a | stats percentile(a, 101)", 10, "a percentile is a number from 0 to 100"),
    ("a | stats p95(a, 5)", 10, "`p95` takes one argument, found 2"),
    ("a | stats sum(a), sum(a)", 18, "two aggregates would both be named `sum_a`"),
    ("a | stats count() as n, sum(a) as n", 34, "the column name `n` is used twice"),
    ("a | stats count() as", 20, "expected a column name after `as`"),
    ("a | stats count( by x", 20, "expected `)` to close `count(`"),
    ("a | timechart count()", 14, "`timechart` needs a bucket size first"),
    ("a | timechart span=5x count()", 19, "expected a duration after `span=`"),
    ("a | timechart span= count()", 20, "expected a duration after `span=`"),
    ("a | timechart span=0s count()", 19, "`span` must be a whole number of seconds"),
    ("a | timechart span=500ms count()", 19, "`span` must be a whole number of seconds"),
    ("a | timechart span=5m", 21, "expected an aggregate"),
    ("a | timechart span=5m count() by a, b", 33, "`timechart` takes one `by` field, found 2"),
    ("a | lookup", 10, "expected a lookup table name after `lookup`"),
    ("a | lookup tor", 14, "expected the key column after the table name"),
    ("a | lookup tor ip as", 20, "expected a column name after `as`"),
    ("a | lookup tor ip output", 24, "expected a column name after `output`"),
    ("a | lookup {{ b }} k", 11, "`lookup` takes the name of a lookup table"),
    ("a | join {{ b }}", 16, "expected `on <column>` after the table"),
    ("a | join on k", 9, "expected a table to join"),
    ("a | join tor on k", 9, "expected a table to join"),
    ("a | join type=outer {{ b }} on x", 14, "expected left, inner or anti after `type=`, found `outer`"),
    ("a | join {{ b }} on", 19, "expected a column name after `on`"),
    ("a | join {{ b }} on k =", 23, "expected the table's column name after `=`"),
    ("a | join {{ b }} on k prefix", 28, "expected a prefix after `prefix`"),
    ("a | rex", 7, "expected a field name after `rex`"),
    ("a | rex f", 9, "expected a regex in quotes after the field"),
    ("a | rex f \"abc\"", 10, "this regex has no named group"),
    ("a | rex f \"(?P<a>\"", 10, "this regex is not valid"),
    ("a | groupbycount", 16, "expected a field name after `groupbycount`"),
    ("a | sum", 7, "expected a field name after `sum`"),
    ("a | percentile f", 16, "expected a percentile number"),
    ("a | percentile 150, f", 15, "a percentile is a number from 0 to 100"),
    ("a | count by", 12, "expected a field name after `by`"),
    ("a | head 1 }}", 11, "expected `|` or the end of the query after the `head` stage, found `}}`"),
])
def test_stage_errors_have_exact_positions(text, position, fragment):
    error = err(text)
    assert error.position == position
    assert fragment in error.message
