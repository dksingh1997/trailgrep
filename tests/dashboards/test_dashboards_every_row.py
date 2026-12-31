"""A chart draws every row of its result, or says which rows it could not draw.

Two rows never share a bar, a point or a cell so that one of them is lost. Every field
the query groups by names the row; rows that still fall on one mark are put together
when the aggregate allows it, and otherwise the result is shown as a table that says
why. Events without a country are a row of the map table, rows without a time that
can be read are counted on the chart, and a number over several series is the value
across them or says which series it shows."""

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
B30, B40, B50 = "2026-12-21T11:30:00Z", "2026-12-21T11:40:00Z", "2026-12-21T11:50:00Z"
#: host, outcome, user, how many events. Event `n` is 100 seconds older than `n - 1`.
GROUPS = [("a", "ok", "ada", 3), ("a", "failed", "ada", 2), ("a", "failed", "bob", 4),
          ("b", "ok", "bob", 1), ("b", "failed", "cy", 5)]
COUNTRIES = ["US", "de", "", None]      # event 13 says `DE`


def stamp(epoch):
    return timestamp(epoch)[:19] + "Z"


def events():
    """15 events: 6 of host a from 11:50 on, 3 of a and 3 of b from 11:40 on, 3 of b
    from 11:30 on. `n` runs from 0, the newest, to 14."""
    out = []
    for host, outcome, user, count in GROUPS:
        for _ in range(count):
            number = len(out)
            event = {"_time": stamp(NOW - 60 - number * 100), "_id": "e%02d" % number,
                     "_type": "t", "host": host, "outcome": outcome, "user": user,
                     "n": number}
            country = "DE" if number == 13 else COUNTRIES[number % 4]
            if country is not None:
                event["country"] = country
            out.append(event)
    return out


_APP = []


def app():
    """One app for every test: nothing here changes it."""
    if not _APP:
        made = FakeApp(now=lambda: float(NOW))
        made.engine.add("main", events())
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
    body = model.clean({"name": "Rows", "panels": [panel],
                        "range": {"start": "-1h", "end": "now"}})
    out = Runner(app(), cache_seconds=0).run(request(), body)
    assert out["errors"] == 0, out["panels"][0]["error"]
    return out["panels"][0]["data"]


def series(data):
    return {item["name"]: item["values"] for item in data["series"]}


def drawn(data):
    """Every number a chart with series draws, added up."""
    return sum(value for item in data["series"] for value in item["values"] if value)


# ----------------------------------------------------------------- bars over names


@pytest.mark.parametrize("chart", ["bar", "line", "area"])
@pytest.mark.parametrize("options", [{"x": "host"}, {"series": "outcome"},
                                     {"x": "host", "series": "outcome"}, {}])
def test_naming_one_of_two_grouping_fields_draws_every_row(chart, options):
    """`options.x` names the field of the bars. The other field the query groups by
    still splits them: the four rows are four values, and they add up to 15."""
    data = draw("_type=t | stats count() by host, outcome", chart, options)
    assert data["kind"] == chart and data["categories"] == ["a", "b"]
    assert series(data) == {"failed": [6, 5], "ok": [3, 1]}
    assert drawn(data) == 15 and data["truncated"] is False and "note" not in data


@pytest.mark.parametrize("options", [{"x": "outcome"}, {"series": "host"},
                                     {"x": "outcome", "series": "host"}])
def test_the_other_field_may_be_the_axis(options):
    data = draw("_type=t | stats count() by host, outcome", "bar", options)
    assert data["categories"] == ["failed", "ok"] and data["x_label"] == "outcome"
    assert series(data) == {"a": [6, 3], "b": [5, 1]}


@pytest.mark.parametrize("options", [{}, {"x": "host"}, {"x": "host", "series": "outcome"}])
def test_a_third_grouping_field_is_joined_to_the_name_of_the_series(options):
    """Five rows by host, outcome and user. A bar chart has an axis and a series, so
    the user joins the outcome in the name of the series: five values, none lost."""
    data = draw("_type=t | stats count() by host, outcome, user", "bar", options)
    assert data["categories"] == ["a", "b"]
    assert series(data) == {"failed / ada": [2, 0], "failed / bob": [4, 0],
                            "ok / ada": [3, 0], "failed / cy": [0, 5], "ok / bob": [0, 1]}
    assert drawn(data) == 15


@pytest.mark.parametrize("stage,a,b", [
    ("count()", 9, 6),                      # together the rows of a host are that many
    ("sum(n) as total", 36, 69),
    ("max(n) as top", 8, 14),               # the larger of two maxima is the maximum
    ("min(n) as low", 0, 9),
])
def test_rows_on_one_bar_are_put_together_as_the_aggregate_allows(stage, a, b):
    """`fields` takes the outcome away, so a host has two rows and one bar."""
    name = stage.split(" as ")[-1] if " as " in stage else "count"
    data = draw("_type=t | stats %s by host, outcome | fields host, %s" % (stage, name), "bar")
    assert data["categories"] == ["a", "b"] and series(data) == {name: [a, b]}


@pytest.mark.parametrize("chart,mark", [("bar", "bar"), ("line", "point")])
def test_rows_on_one_bar_that_have_no_value_together_are_shown_as_a_table(chart, mark):
    """Two averages cannot be made into the average of both. The chart is not drawn
    with one of them: the four rows are shown, and the panel says why."""
    data = draw("_type=t | stats avg(n) as mean by host, outcome | fields host, mean", chart)
    assert data["kind"] == "table" and data["total_rows"] == 4 and len(data["rows"]) == 4
    assert data["note"] == ("Several rows of this result fall on the same %s, and their "
                            "values of `mean` cannot be made into one. The result is shown "
                            "as a table." % mark)


def test_values_that_read_the_same_are_one_bar():
    """After the `eval` two rows are called `a`. They are one bar of 15, not the last
    of the two."""
    data = draw("_type=t | stats count() by host | eval host=if(host == \"b\", \"a\", host)",
                "bar")
    assert data["categories"] == ["a"] and series(data) == {"count": [15]}


# ----------------------------------------------------------------- over time


def test_rows_of_one_bucket_are_added_and_averages_are_not_drawn_as_one():
    data = draw("_type=t | timechart span=10m count() by host | fields _time, count", "line")
    assert data["x"][-3:] == [B30, B40, B50]
    assert series(data) == {"count": [0, 0, 0, 3, 6, 6]}
    data = draw("_type=t | timechart span=10m avg(n) as mean by host | fields _time, mean",
                "area")
    assert data["kind"] == "table" and len(data["rows"]) == 4
    assert "fall on the same point" in data["note"] and "`mean`" in data["note"]


def test_a_time_that_cannot_be_read_is_counted_and_said():
    """A stage after `timechart` wrote words where two of the three times were. Those
    rows have no place on the axis: the chart draws the third and says so."""
    query = "_type=t | timechart span=10m count() | eval _time=if(count > 3, \"soon\", _time)"
    for chart in ("line", "bar"):
        data = draw(query, chart)
        assert data["kind"] == chart and series(data) == {"count": [0, 0, 0, 3, 0, 0]}
        assert data["untimed_rows"] == 2 and data["truncated"] is True
        assert data["note"] == ("2 rows of the result have no time that can be read and "
                                "are not drawn.")
    one = draw("_type=t | timechart span=10m count() | eval _time=if(count < 4, \"soon\", "
               "_time)", "line")
    assert one["untimed_rows"] == 1 and drawn(one) == 12
    assert one["note"] == "1 row of the result has no time that can be read and is not drawn."
    whole = draw("_type=t | timechart span=10m count()", "line")
    assert "untimed_rows" not in whole and whole["truncated"] is False and "note" not in whole


def test_a_result_without_any_time_that_can_be_read_is_shown_as_a_table():
    """The query writes its times as text for people. No row can be placed, so the
    chart is not drawn empty as if nothing had matched."""
    query = "_type=t | timechart span=10m count() | eval _time=strftime(_time, \"%d %b %H:%M\")"
    for chart in ("line", "bar", "heatmap"):
        text = query if chart != "heatmap" else query.replace("count()", "count() by host")
        data = draw(text, chart)
        assert data["kind"] == "table" and data["total_rows"] == (4 if chart == "heatmap" else 3)
        # the times are shown as the text they are, not as instants
        assert data["rows"][0][0] == "21 Dec 11:30"
        assert data["columns"][0] == {"name": "_time", "type": "text"}
        assert data["note"] == ("No row of this result has a time that can be read, so it "
                                "cannot be drawn over time. The result is shown as a table.")


def test_times_that_are_not_on_the_buckets_of_the_span_are_all_drawn():
    """A stage moved every time by 90 seconds. The buckets of the span have no place
    for them, so the axis is made of the times the result has."""
    data = draw("_type=t | timechart span=10m count() | eval _time=to_epoch(_time) + 90", "line")
    assert data["x"] == ["2026-12-21T11:31:30Z", "2026-12-21T11:41:30Z", "2026-12-21T11:51:30Z"]
    assert series(data) == {"count": [3, 6, 6]} and "untimed_rows" not in data
    split = draw("_type=t | timechart span=10m count() by host "
                 "| eval _time=to_epoch(_time) + 90", "area")
    assert series(split) == {"a": [0, 3, 6], "b": [3, 3, 0]}


# ----------------------------------------------------------------- heat map


def test_a_heat_map_with_a_third_grouping_field_has_a_cell_for_every_row():
    data = draw("_type=t | stats count() by host, outcome, user", "heatmap")
    assert data["x"] == ["a", "b"]
    assert sorted(data["y"]) == ["failed / ada", "failed / bob", "failed / cy", "ok / ada",
                                 "ok / bob"]
    places = [(column, line) for column, line, _ in data["cells"]]
    assert len(set(places)) == len(places) == 5        # no two rows in one cell
    assert sum(value for _, _, value in data["cells"]) == 15
    found = {(data["x"][column], data["y"][line]): value
             for column, line, value in data["cells"]}
    assert found[("a", "failed / bob")] == 4 and found[("b", "failed / cy")] == 5


def test_rows_in_one_cell_are_added_or_shown_as_a_table():
    data = draw("_type=t | stats count() by host, outcome, user | fields host, outcome, count",
                "heatmap")
    assert (data["x"], data["y"]) == (["a", "b"], ["failed", "ok"])
    assert data["cells"] == [[0, 0, 6], [0, 1, 3], [1, 0, 5], [1, 1, 1]]
    assert (data["min"], data["max"]) == (1, 6)
    data = draw("_type=t | stats avg(n) as mean by host, outcome, user "
                "| fields host, outcome, mean", "heatmap")
    assert data["kind"] == "table" and data["total_rows"] == 5
    assert "fall on the same cell" in data["note"]


def test_a_heat_map_over_time_counts_the_rows_it_cannot_place():
    data = draw("_type=t | timechart span=10m count() by host "
                "| eval _time=if(count > 3, \"soon\", _time)", "heatmap")
    assert data["kind"] == "heatmap" and data["time"] is True
    assert sum(value for _, _, value in data["cells"]) == 9
    assert data["untimed_rows"] == 1 and data["truncated"] is True
    assert "1 row of the result has no time" in data["note"]


# ----------------------------------------------------------------- one number


def test_a_number_over_a_count_by_field_is_the_count_and_its_line_has_a_point_a_bucket():
    data = draw("_type=t | timechart span=10m count() by host", "stat")
    assert data["value"] == 15 and data["label"] == "count"
    assert data["sparkline"] == [{"t": B30, "v": 3}, {"t": B40, "v": 6}, {"t": B50, "v": 6}]
    assert "shown_series" not in data and "note" not in data


def test_a_number_over_a_maximum_by_field_is_the_maximum_over_the_series():
    """11:40 holds a maximum of 8 for host a and of 11 for host b: the bucket is 11.
    The number is the newest bucket, as for a time chart without `by`."""
    data = draw("_type=t | timechart span=10m max(n) as top by host", "stat")
    assert [point["v"] for point in data["sparkline"]] == [14, 11, 5]
    assert data["value"] == 5 and "shown_series" not in data
    low = draw("_type=t | timechart span=10m min(n) as low by host", "stat")
    assert [point["v"] for point in low["sparkline"]] == [12, 6, 0] and low["value"] == 0


def test_a_number_over_an_average_by_field_shows_one_series_and_says_which():
    """Averages of two hosts are not the average of both. The number is one series,
    the trend line is that series alone, and the panel says which of how many."""
    data = draw("_type=t | timechart span=10m avg(n) as mean by host", "stat")
    assert data["value"] == 2.5 and data["label"] == "a: mean"
    assert data["shown_series"] == {"name": "a", "of": 2}
    assert data["sparkline"] == [{"t": B40, "v": 7.0}, {"t": B50, "v": 2.5}]
    assert data["note"] == ("This number is the series a, one of 2 in the result: `mean` "
                            "cannot be made into one value across series. Filter the query "
                            "to choose a series, or leave `by` out.")


def test_one_series_is_a_number_like_any_other():
    data = draw("_type=t host=a | timechart span=10m avg(n) as mean by host", "stat")
    assert data == {"kind": "stat", "value": 2.5, "label": "mean", "unit": None,
                    "sparkline": [{"t": B40, "v": 7.0}, {"t": B50, "v": 2.5}]}


def test_averages_of_one_bucket_that_nothing_tells_apart_are_shown_as_a_table():
    data = draw("_type=t | timechart span=10m avg(n) as mean by host | fields _time, mean",
                "stat")
    assert data["kind"] == "table" and len(data["rows"]) == 4
    assert data["note"] == ("Several rows of this result have the same time, and `mean` "
                            "cannot be made into one value for them; the result is shown "
                            "as a table.")


def test_a_trend_line_over_series_is_cut_by_buckets_and_the_number_is_whole(monkeypatch):
    monkeypatch.setattr(shapes, "MAX_ROWS", 2)
    data = draw("_type=t | timechart span=10m count() by host", "stat")
    assert data["value"] == 15
    assert data["sparkline"] == [{"t": B40, "v": 6}, {"t": B50, "v": 6}]
    assert data["sparkline_cut"] == {"kept": 2, "of": 3}


# ----------------------------------------------------------------- by country


def test_events_without_a_country_are_a_row_of_the_map_table():
    """Four events say `US`, four `de` or `DE`, four have an empty country. The four
    count: the total is 12 and every share is a third."""
    data = draw("_type=t | stats count() by country", "map-table")
    assert data["kind"] == "map-table" and data["total"] == 12 and data["max"] == 4
    assert data["rows"] == [
        {"code": None, "name": "Unknown", "value": 4, "share": 0.3333},
        {"code": "DE", "value": 4, "share": 0.3333},
        {"code": "US", "value": 4, "share": 0.3333}]
    assert data["truncated"] is False
    # the row is cut by `limit` like any other, and the total is still of all of them
    first = draw("_type=t | stats count() by country | sort -count, country", "map-table",
                 {"limit": 1})
    assert len(first["rows"]) == 1 and first["total"] == 12 and first["truncated"] is True


def test_a_country_that_is_null_counts_as_unknown_too():
    data = draw("_type=t | stats count() by host | eval country=if(host == \"a\", \"US\", null)",
                "map-table", {"country": "country"})
    assert data["rows"] == [{"code": "US", "value": 9, "share": 0.6},
                            {"code": None, "name": "Unknown", "value": 6, "share": 0.4}]
    assert data["total"] == 15


def test_every_event_with_a_country_leaves_no_unknown_row():
    data = draw("_type=t country=US | stats count() by country", "map-table")
    assert data["rows"] == [{"code": "US", "value": 4, "share": 1.0}]


def test_rows_of_one_country_that_have_no_value_together_are_shown_as_a_table():
    """`de` and `DE` are one country. Their counts are added; their averages are not,
    and an average is no share of anything: every row of the result is in the table."""
    data = draw("_type=t | stats avg(n) as mean by country", "map-table")
    assert data["kind"] == "table" and data["total_rows"] == 4
    assert len(data["rows"]) == 4 and "share" not in str(data)
    assert data["note"].startswith("A map table shows the parts of a whole, and `mean` is "
                                   "not a count or a sum")
