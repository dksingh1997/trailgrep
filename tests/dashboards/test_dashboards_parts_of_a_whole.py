"""A chart adds values to each other only when they add up to something.

A stack, a total, a share and a slice of a pie are sums. A count and a sum add up to a
whole, also under another name, multiplied by a number or added to each other. An
average, a maximum or a distinct count of each group adds up to nothing: a panel that
would show such a sum shows the result as it is and says why. The parts that are shown
are made from every row of the result, and a row that cannot be shown is counted beside
them."""

import importlib

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.dashboards import model
from trailgrep.dashboards.runner import Runner
from trailgrep.store import timestamp

#: The module: `trailgrep.dashboards.shape` by that name is the function it exports.
shapes = importlib.import_module("trailgrep.dashboards.shape")

NOW = 1797854400         # 2026-12-21T12:00:00Z
#: minutes before NOW, country, host, bytes, delta, maybe (two events have none)
EVENTS = [(5, "US", "a", 10, 5, 1), (6, "US", "b", 30, -8, 2), (7, "DE", "a", 5, 1, 3),
          (15, "DE", "a", 15, 2, 4), (16, "DE", "b", 40, 3, 5), (17, "FR", "b", 0, 0, None),
          (25, "FR", "b", 0, 0, None)]
#: `stats ... by country`: DE has 3 events and 60 bytes, FR 2 and 0, US 2 and 40.
NOT_SUMS = ["avg(bytes)", "max(bytes)", "min(bytes)", "dc(host)", "p50(bytes)",
            "stdev(bytes)"]
PARTS = ["pie", "map-table"]
#: A lookup table by country. It has a column `c`, which some queries here call a count.
LANDS = [{"country": "DE", "c": 1000, "area": 357}, {"country": "US", "c": 2000, "area": 9834}]
STARTS = {"pie": "A pie chart shows the parts of a whole, and `%s` ",
          "map-table": "A map table shows the parts of a whole, and `%s` "}

_APP = []


def app():
    """One app for every test: nothing here changes it."""
    if not _APP:
        made = FakeApp(now=lambda: float(NOW))
        events = []
        for number, (minutes, country, host, size, delta, maybe) in enumerate(EVENTS):
            event = {"_time": timestamp(NOW - minutes * 60)[:19] + "Z", "_id": "e%d" % number,
                     "_type": "t", "country": country, "host": host, "bytes": size,
                     "delta": delta}
            if maybe is not None:
                event["maybe"] = maybe
            events.append(event)
        made.engine.add("main", events)
        made.services["lookups"] = {"lands": LANDS}
        _APP.append(made)
    return _APP[0]


def request():
    found = Request.build("POST", "/v1/dashboards/x/run")
    found.principal = Principal.system()
    found.access = AllowAll(found.principal)
    return found


def draw(query, chart, options=None):
    """The data of one panel, as a run of the dashboard answers it."""
    panel = {"query": query, "chart": chart}
    if options:
        panel["options"] = options
    body = model.clean({"name": "Parts", "panels": [panel],
                        "range": {"start": "-1h", "end": "now"}})
    out = Runner(app(), cache_seconds=0).run(request(), body)
    assert out["errors"] == 0, out["panels"][0]["error"]
    return out["panels"][0]["data"]


def series(data):
    return {item["name"]: item["values"] for item in data["series"]}


def as_it_is(data, rows, start):
    """The result is a table of every row, with the reason, and no share of anything."""
    assert data["kind"] == "table" and data["total_rows"] == len(rows)
    assert data["rows"] == rows
    assert data["note"].startswith(start), data["note"]
    assert "share" not in data and "total" not in data and "slices" not in data


# ------------------------------------------------------ the parts of a whole


def test_counts_by_country_have_a_share_each():
    data = draw("_type=t | stats count() by country", "map-table")
    assert data["rows"] == [{"code": "DE", "value": 3, "share": 0.4286},
                            {"code": "FR", "value": 2, "share": 0.2857},
                            {"code": "US", "value": 2, "share": 0.2857}]
    assert data["total"] == 7 and data["truncated"] is False and "note" not in data


def test_sums_by_country_have_a_share_each_and_a_sum_of_zero_is_a_row():
    data = draw("_type=t | stats sum(bytes) as b by country", "map-table")
    assert data["rows"] == [{"code": "DE", "value": 60, "share": 0.6},
                            {"code": "US", "value": 40, "share": 0.4},
                            {"code": "FR", "value": 0, "share": 0.0}]
    assert data["total"] == 100 and "note" not in data


@pytest.mark.parametrize("chart", PARTS)
@pytest.mark.parametrize("made", NOT_SUMS)
def test_a_value_that_does_not_add_up_has_no_share_and_no_slice(made, chart):
    """The averages of three countries add up to nothing, so no country has a share of
    them. Before, the map table gave DE and US "50 %" each of a total of 40."""
    data = draw("_type=t | stats %s as v by country" % made, chart)
    values = draw("_type=t | stats %s as v by country" % made, "table")["rows"]
    assert [row[0] for row in values] == ["DE", "FR", "US"]
    as_it_is(data, values, STARTS[chart] % "v" + "is not a count or a sum")
    assert data["note"].endswith("A bar chart compares values like these.")


@pytest.mark.parametrize("chart", PARTS)
def test_a_value_below_zero_is_no_part_of_a_whole(chart):
    """US sums to -3. A pie of the rest alone would say that DE is all of it."""
    data = draw("_type=t | stats sum(delta) as d by country", chart)
    as_it_is(data, [["DE", 6], ["FR", 0], ["US", -3]],
             STARTS[chart] % "d" + "has a value below zero")


def test_a_part_of_zero_is_a_slice():
    data = draw("_type=t | stats sum(bytes) as b by country", "pie")
    assert data == {"kind": "pie", "label": "b", "total": 100, "truncated": False,
                    "slices": [{"name": "DE", "value": 60}, {"name": "US", "value": 40},
                               {"name": "FR", "value": 0}]}


@pytest.mark.parametrize("chart", PARTS)
def test_a_row_without_a_number_is_counted_beside_the_parts(chart):
    """No event of FR has `maybe`: its sum is no number. The row is not a part, and the
    panel says that one row is not shown."""
    data = draw("_type=t | stats sum(maybe) as m by country", chart)
    assert data["kind"] == chart and data["total"] == 15
    assert data["truncated"] is True
    assert data["note"] == "1 row of the result has no number in `m` and is not shown."
    if chart == "pie":
        assert data["slices"] == [{"name": "DE", "value": 12}, {"name": "US", "value": 3}]
    else:
        assert data["rows"] == [{"code": "DE", "value": 12, "share": 0.8},
                                {"code": "US", "value": 3, "share": 0.2}]


def test_the_total_and_the_shares_of_a_map_table_are_made_from_every_row(monkeypatch):
    """Five rows and a chart that draws two: the countries are still counted in full."""
    monkeypatch.setattr(shapes, "MAX_ROWS", 2)
    data = draw("_type=t | stats count() by country, host", "map-table")
    assert data["total"] == 7 and data["truncated"] is False
    assert data["rows"] == [{"code": "DE", "value": 3, "share": 0.4286},
                            {"code": "FR", "value": 2, "share": 0.2857},
                            {"code": "US", "value": 2, "share": 0.2857}]


def test_the_total_of_a_pie_is_made_from_every_row(monkeypatch):
    monkeypatch.setattr(shapes, "MAX_ROWS", 2)
    data = draw("_type=t | stats count() by country, host", "pie")
    assert data["slices"] == [{"name": "DE / a", "value": 2}, {"name": "FR / b", "value": 2},
                              {"name": "DE / b", "value": 1}, {"name": "US / a", "value": 1},
                              {"name": "US / b", "value": 1}]
    assert data["total"] == 7 and data["truncated"] is False
    # the slices that have no room of their own are one slice, and nothing is lost
    few = draw("_type=t | stats count() by country, host", "pie", {"limit": 2})
    assert few["slices"] == [{"name": "DE / a", "value": 2}, {"name": "Other", "value": 5}]
    assert few["total"] == 7 and few["truncated"] is False


# ------------------------------------------------- under another name, or computed


@pytest.mark.parametrize("chart", PARTS)
def test_a_count_under_another_name_is_still_a_count(chart):
    data = draw("_type=t | stats count() by country | rename count as hits", chart)
    assert data["kind"] == chart and data["label"] == "hits" and data["total"] == 7


@pytest.mark.parametrize("chart", PARTS)
def test_an_average_under_another_name_is_still_no_share(chart):
    data = draw("_type=t | stats avg(bytes) as m by country | rename m as mean", chart)
    as_it_is(data, [["DE", 20.0], ["FR", 0.0], ["US", 20.0]],
             STARTS[chart] % "mean" + "is not a count or a sum")


def test_a_grouping_field_under_another_name_still_splits_the_bars():
    """Five rows: two hosts in DE and in US, one in FR. Each is a bar of its own."""
    data = draw("_type=t | stats count() by country, host | rename host as machine", "bar")
    assert data["categories"] == ["DE", "FR", "US"]
    assert series(data) == {"a": [2, 0, 1], "b": [1, 2, 1]}


@pytest.mark.parametrize("computed", ["round(b / 10, 1)", "b / 10", "b * 0.1", "0.1 * b",
                                      "b"])
def test_a_sum_times_a_number_still_adds_up(computed):
    data = draw("_type=t | stats sum(bytes) as b by country | eval kb = %s "
                "| fields country, kb" % computed, "map-table")
    assert data["kind"] == "map-table" and data["label"] == "kb"
    assert [(row["code"], row["share"]) for row in data["rows"]] == [
        ("DE", 0.6), ("US", 0.4), ("FR", 0.0)]


@pytest.mark.parametrize("query", [
    "stats avg(bytes) as m by country | eval v = round(m, 1)",
    "stats count() as c by country | eval v = c + 100",
    "stats count() as c by country | eval v = c * c",
    "stats count() as c by country | eval v = 100 / c",
    "stats count() as c by country | eval v = if(c > 2, c, 0)",
    # a count that a later stage writes an average over is no count any more
    "stats count() as v, avg(bytes) as m by country | eval v = m",
    # a sum divided by a count is an average, whatever it is called
    "stats sum(bytes) as b, count() as c by country | eval v = b / c",
    "stats sum(bytes) as b, count() as c by country | eval v = b * c",
    "stats count() as c, avg(bytes) as m by country | eval v = c + m",
    "stats count() as c by country | eval v = coalesce(c, 5)",
    "stats count() as c by country | eval v = abs(c)",
])
def test_what_a_query_computes_some_other_way_is_not_known_to_add_up(query):
    data = draw("_type=t | %s | fields country, v" % query, "map-table")
    assert data["kind"] == "table" and len(data["rows"]) == 3
    assert data["note"].startswith(STARTS["map-table"] % "v" + "is not a count or a sum")


@pytest.mark.parametrize("query, parts", [
    # 60 bytes and 3 events in DE, 40 and 2 in US, 0 and 2 in FR
    ("stats sum(bytes) as b, count() as c by country | eval v = b + c",
     [("DE", 63), ("US", 42), ("FR", 2)]),
    ("stats sum(bytes) as b, count() as c by country | eval v = c + b * 2",
     [("DE", 123), ("US", 82), ("FR", 2)]),
    # FR has no `maybe`, so its sum is no number: with a 0 in its place it adds up
    ("stats sum(maybe) as m, count() as c by country | eval v = coalesce(m, 0) + c",
     [("DE", 15), ("US", 5), ("FR", 2)]),
    ("stats sum(bytes) as b by country | eval v = floor(b / 7)",
     [("DE", 8), ("US", 5), ("FR", 0)]),
    ("stats sum(bytes) as b by country | eval v = ceil(b / 7)",
     [("DE", 9), ("US", 6), ("FR", 0)]),
])
def test_counts_and_sums_added_to_each_other_still_add_up(query, parts):
    data = draw("_type=t | %s | fields country, v" % query, "pie")
    assert data["kind"] == "pie" and "note" not in data
    assert [(item["name"], item["value"]) for item in data["slices"]] == parts
    assert data["total"] == sum(value for _, value in parts)


def test_a_sum_divided_by_a_number_that_the_query_names_still_adds_up():
    data = draw("let unit = 10; _type=t | stats sum(bytes) as b by country "
                "| eval v = b / $unit | fields country, v", "map-table")
    assert [(row["code"], row["value"], row["share"]) for row in data["rows"]] == [
        ("DE", 6, 0.6), ("US", 4, 0.4), ("FR", 0, 0.0)]


def test_a_sum_added_to_a_sum_without_a_value_is_a_row_without_a_number():
    """`m + c` is no number for FR, whose `m` is none. The other two are the parts, and
    the panel says that a row is not shown."""
    data = draw("_type=t | stats sum(maybe) as m, count() as c by country "
                "| eval v = m + c | fields country, v", "pie")
    assert data["slices"] == [{"name": "DE", "value": 15}, {"name": "US", "value": 5}]
    assert data["total"] == 20 and data["truncated"] is True
    assert data["note"] == "1 row of the result has no number in `v` and is not shown."


def test_the_difference_of_two_sums_is_stacked_like_a_sum():
    data = draw("_type=t | stats sum(bytes) as b, count() as c by country, host "
                "| eval v = b - c | fields country, host, v", "bar")
    assert data["additive"] is True and data["stacked"] is True
    # no event of host a in FR: nothing less nothing is 0
    assert series(data) == {"a": [18, 0, 9], "b": [39, -2, 29]}


def test_a_count_that_a_lookup_writes_over_is_no_count_any_more():
    """The table has a column `c` for DE and US. Asked for it, the lookup writes it over
    the count of those two; FR keeps its count. The three are parts of nothing."""
    data = draw("_type=t | stats count() as c by country | lookup lands country output c",
                "pie")
    as_it_is(data, [["DE", 1000], ["FR", 2], ["US", 2000]],
             STARTS["pie"] % "c" + "is not a count or a sum")


@pytest.mark.parametrize("query", [
    "stats count() as c by country | lookup lands country output area",
    "stats count() as n by country | lookup lands country",
])
def test_a_lookup_that_brings_other_columns_leaves_the_count_one(query):
    data = draw("_type=t | %s" % query, "pie")
    assert data["kind"] == "pie" and data["total"] == 7 and "note" not in data
    assert data["slices"] == [{"name": "DE", "value": 3}, {"name": "FR", "value": 2},
                              {"name": "US", "value": 2}]


# --------------------------------------------------------------- stacks


def test_counts_split_by_a_second_field_are_stacked():
    data = draw("_type=t | stats count() by country, host", "bar")
    assert data["stacked"] is True and data["additive"] is True and "note" not in data
    assert series(data) == {"a": [2, 0, 1], "b": [1, 2, 1]}


def test_a_panel_may_leave_counts_side_by_side():
    data = draw("_type=t | stats count() by country, host", "bar", {"stacked": False})
    assert data["stacked"] is False and data["additive"] is True and "note" not in data


@pytest.mark.parametrize("asked", [None, True])
def test_averages_are_never_stacked(asked):
    """A stack of the averages of two hosts has the height of no number the query made.
    The panel that asked for one is told; the one that did not is just not stacked."""
    options = {} if asked is None else {"stacked": asked}
    data = draw("_type=t | stats avg(bytes) as m by country, host", "bar", options)
    assert data["kind"] == "bar" and data["stacked"] is False and data["additive"] is False
    assert series(data) == {"a": [10.0, None, 10.0], "b": [40.0, 0.0, 30.0]}
    if asked:
        assert data["note"] == ("The series are not stacked: `m` is not a count or a sum, "
                                "so its values cannot be added up.")
    else:
        assert "note" not in data


def test_a_chart_of_a_count_and_an_average_does_not_add_them():
    data = draw("_type=t | stats count() as c, avg(bytes) as m by country", "bar",
                {"stacked": True})
    assert data["additive"] is False and data["stacked"] is False
    assert "`m` is not a count or a sum" in data["note"]


def test_an_area_of_counts_is_stacked_and_one_of_averages_is_not():
    counts = draw("_type=t | timechart span=10m count() by host", "area")
    assert counts["stacked"] is True and counts["additive"] is True
    assert series(counts) == {"a": [0, 0, 0, 0, 1, 2], "b": [0, 0, 0, 1, 2, 1]}
    means = draw("_type=t | timechart span=10m avg(bytes) as m by host", "area")
    assert means["stacked"] is False and means["additive"] is False and "note" not in means
    assert series(means) == {"a": [None, None, None, None, 15.0, 7.5],
                             "b": [None, None, None, 0.0, 20.0, 30.0]}


@pytest.mark.parametrize("chart", ["bar", "line", "area"])
def test_a_chart_over_time_asked_to_stack_averages_says_why_it_does_not(chart):
    data = draw("_type=t | timechart span=10m avg(bytes) as m by host", chart,
                {"stacked": True})
    assert data["kind"] == chart and data["stacked"] is False and data["additive"] is False
    assert data["note"] == ("The series are not stacked: `m` is not a count or a sum, so "
                            "its values cannot be added up.")


def test_one_series_that_cannot_be_stacked_needs_no_word():
    """One series of averages is drawn the same stacked or not: there is nothing to
    say, and still nobody may add its values up."""
    data = draw("_type=t | timechart span=10m avg(bytes) as m", "bar", {"stacked": True})
    assert [item["name"] for item in data["series"]] == ["m"]
    assert data["stacked"] is False and data["additive"] is False and "note" not in data


def test_two_sums_on_one_chart_may_be_stacked():
    data = draw("_type=t | timechart span=10m sum(bytes) as b, count() as c", "area")
    assert data["stacked"] is True and data["additive"] is True
    assert series(data) == {"b": [0, 0, 0, 0, 55, 45], "c": [0, 0, 0, 1, 3, 3]}


def test_a_line_of_counts_says_that_they_add_up():
    data = draw("_type=t | timechart span=10m count() by host", "line")
    assert data["additive"] is True and data["stacked"] is False


# ------------------------------------------------ what a computed column is


def test_a_count_divided_by_a_number_is_zero_where_there_were_no_events():
    """`rate` is the count of a bucket divided by ten: with no events it is 0, as the
    count is, and it adds up as the count does."""
    data = draw("_type=t | timechart span=10m count() as c by host | eval rate = c / 10 "
                "| fields _time, host, rate", "line")
    assert series(data) == {"a": [0, 0, 0, 0, 0.1, 0.2], "b": [0, 0, 0, 0.1, 0.2, 0.1]}
    assert data["additive"] is True


def test_a_count_with_something_added_has_no_value_where_there_were_no_events():
    """Nothing made a row for the buckets without events, so nothing added 100 there: a
    0 on the line would be a value the query never gave."""
    data = draw("_type=t | timechart span=10m count() as c by host | eval c = c + 100",
                "line")
    assert series(data) == {"a": [None, None, None, None, 101, 102],
                            "b": [None, None, None, 101, 102, 101]}
    assert data["additive"] is False


def test_a_number_over_time_adds_up_only_what_adds_up():
    """Three buckets of 1, 3 and 3 events. Doubled they are 14 in all; with 100 added
    to each, their sum is no number of anything, and the newest bucket is shown."""
    doubled = draw("_type=t | timechart span=10m count() as c | eval c = c * 2", "stat")
    assert doubled["value"] == 14
    more = draw("_type=t | timechart span=10m count() as c | eval c = c + 100", "stat")
    assert more["value"] == 103
    assert [point["v"] for point in more["sparkline"]] == [101, 103, 103]


# ------------------------------------------------------------- heat map


@pytest.mark.parametrize("query, fill", [
    ("timechart span=10m count() by host", 0),
    ("timechart span=10m sum(bytes) as b by host", 0),
    ("timechart span=10m dc(country) as n by host", 0),
    ("timechart span=10m avg(bytes) as m by host", None),
    ("timechart span=10m max(bytes) as m by host", None),
    ("stats count() by country, host", 0),
    ("stats avg(bytes) as m by country, host", None),
])
def test_a_heat_map_says_what_a_cell_without_a_row_holds(query, fill):
    data = draw("_type=t | %s" % query, "heatmap")
    assert data["kind"] == "heatmap" and "fill" in data and data["fill"] == fill
    assert (data["fill"] is None) == (fill is None)
