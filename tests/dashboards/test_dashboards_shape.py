"""Chart-ready data: one shape per chart type, from real query results."""

from trailgrep.api.testing import FakeApp
from trailgrep.auth import Principal
from trailgrep.dashboards.shape import shape
from trailgrep.query import parse

NOW = 1797854400         # 2026-12-21T12:00:00Z
START = NOW - 3600


def app_with_events():
    app = FakeApp(now=lambda: float(NOW))
    events = []
    for minute in range(30):                       # 11:00 .. 11:29
        events.append({
            "_time": "2026-12-21T11:%02d:00.000Z" % minute, "_type": "aws:cloudtrail",
            "eventName": "GetObject" if minute % 2 else "PutObject",
            "bytes": minute,
            "ecs": {"user": {"name": "u%d" % (minute % 3)},
                    "event": {"action": "GetObject" if minute % 2 else "PutObject",
                              "outcome": "failure" if minute % 5 == 0 else "success"},
                    "source": {"ip": "198.51.100.%d" % (minute % 4),
                               "geo": {"country_iso_code": "nl" if minute % 4 else "US"}}}})
    app.engine.add("main", events)
    return app


def draw(app, chart, text, options=None, start=START, end=NOW):
    result = app.query(Principal.system(), text, start, end, 2000)
    return shape(chart, result, parse(text), options or {}, start, end)


def test_stat():
    app = app_with_events()
    assert draw(app, "stat", "* | count") == {
        "kind": "stat", "value": 30, "label": "count", "unit": None, "sparkline": None}
    found = draw(app, "stat", "* | stats sum(bytes) as bytes, count()", {"unit": "bytes"})
    assert found["value"] == sum(range(30)) and found["label"] == "bytes"
    assert found["unit"] == "bytes"
    assert draw(app, "stat", "* | stats sum(bytes) as bytes, count()",
                {"value": "count"})["value"] == 30
    # nothing matched: a count is 0, not missing
    assert draw(app, "stat", "eventName=Nope | count")["value"] == 0
    # a time chart: the total, with the buckets as a sparkline
    found = draw(app, "stat", "* | timechart span=10m count()")
    assert found["value"] == 30
    # instants are printed in one form: no fraction when it is zero
    assert found["sparkline"][:2] == [{"t": "2026-12-21T11:00:00Z", "v": 10},
                                      {"t": "2026-12-21T11:10:00Z", "v": 10}]
    # an average is not added up: the latest bucket is shown
    found = draw(app, "stat", "* | timechart span=10m avg(bytes) as avg_bytes")
    assert found["value"] == 24.5
    # events without a stage: how many matched
    assert draw(app, "stat", "eventName=GetObject")["value"] == 15
    assert draw(app, "stat", "eventName=GetObject")["label"] == "events"


def test_table():
    app = app_with_events()
    found = draw(app, "table", "* | stats count() as calls, latest() as last_seen by eventName "
                               "| sort -calls, eventName")
    assert found == {
        "kind": "table",
        "columns": [{"name": "eventName", "type": "text"}, {"name": "calls", "type": "number"},
                    {"name": "last_seen", "type": "text"}],
        "rows": [["GetObject", 15, "2026-12-21T11:29:00Z"],
                 ["PutObject", 15, "2026-12-21T11:28:00Z"]],
        "total_rows": 2, "truncated": False}
    found = draw(app, "table", "* | stats count() by ecs.source.ip", {"rows": 2})
    assert len(found["rows"]) == 2 and found["total_rows"] == 4 and found["truncated"] is True


def test_table_of_events():
    app = app_with_events()
    found = draw(app, "table", "eventName=GetObject")
    assert [column["name"] for column in found["columns"]] == [
        "_time", "_type", "ecs.event.action", "ecs.event.outcome", "ecs.user.name",
        "ecs.source.ip"]
    assert found["columns"][0]["type"] == "time"
    assert found["rows"][0] == ["2026-12-21T11:29:00Z", "aws:cloudtrail", "GetObject",
                                "success", "u2", "198.51.100.1"]
    found = draw(app, "table", "eventName=GetObject", {"columns": ["bytes", "eventName"]})
    assert found["rows"][0] == [29, "GetObject"]
    # a chart cannot draw events: it says so and shows them as a table
    found = draw(app, "bar", "eventName=GetObject")
    assert found["kind"] == "table" and "returns events" in found["note"]


def test_line_fills_every_bucket_of_the_range():
    app = app_with_events()
    found = draw(app, "line", "* | timechart span=10m count()")
    assert found == {
        "kind": "line",
        "x": ["2026-12-21T11:00:00Z", "2026-12-21T11:10:00Z", "2026-12-21T11:20:00Z",
              "2026-12-21T11:30:00Z", "2026-12-21T11:40:00Z", "2026-12-21T11:50:00Z"],
        "series": [{"name": "count", "values": [10, 10, 10, 0, 0, 0]}],
        "span_seconds": 600, "stacked": False, "additive": True, "truncated": False}
    # an average has no value where there were no events
    found = draw(app, "line", "* | timechart span=10m avg(bytes) as avg_bytes, count()")
    assert [series["name"] for series in found["series"]] == ["avg_bytes", "count"]
    assert found["series"][0]["values"] == [4.5, 14.5, 24.5, None, None, None]
    assert found["series"][1]["values"] == [10, 10, 10, 0, 0, 0]


def test_area_pivots_on_the_by_field():
    app = app_with_events()
    found = draw(app, "area", "* | timechart span=10m count() by eventName")
    assert found["kind"] == "area" and found["stacked"] is True
    assert found["series"] == [{"name": "GetObject", "values": [5, 5, 5, 0, 0, 0]},
                               {"name": "PutObject", "values": [5, 5, 5, 0, 0, 0]}]
    # more series than the limit: the rest are added up as Other
    found = draw(app, "area", "* | timechart span=10m count() by ecs.source.ip", {"limit": 2})
    assert [series["name"] for series in found["series"]] == [
        "198.51.100.0", "198.51.100.1", "Other"]
    assert sum(sum(series["values"]) for series in found["series"]) == 30
    # two aggregates and a by field
    found = draw(app, "line", "* | timechart span=30m count(), sum(bytes) as bytes by eventName")
    assert [series["name"] for series in found["series"]] == [
        "GetObject: bytes", "PutObject: bytes", "GetObject: count", "PutObject: count"]


def test_bar_over_names():
    app = app_with_events()
    found = draw(app, "bar", "* | top 2 ecs.user.name")
    assert found == {"kind": "bar", "categories": ["u0", "u1"], "x_label": "ecs.user.name",
                     "series": [{"name": "count", "values": [10, 10]}], "stacked": False,
                     "additive": True, "truncated": False}
    found = draw(app, "bar", "* | stats count(), sum(bytes) as bytes by eventName | sort eventName")
    assert found["categories"] == ["GetObject", "PutObject"]
    assert found["series"] == [{"name": "count", "values": [15, 15]},
                               {"name": "bytes", "values": [225, 210]}]
    # two grouping fields: the second becomes the series
    found = draw(app, "bar", "* | stats count() by eventName, ecs.event.outcome "
                             "| sort eventName, ecs.event.outcome")
    assert found["categories"] == ["GetObject", "PutObject"] and found["stacked"] is True
    assert found["series"] == [{"name": "failure", "values": [3, 3]},
                               {"name": "success", "values": [12, 12]}]
    found = draw(app, "bar", "* | stats count() by ecs.source.ip | sort -count, ecs.source.ip",
                 {"limit": 3})
    assert len(found["categories"]) == 3 and found["truncated"] is True
    # over time it is a time chart drawn with bars
    found = draw(app, "bar", "* | timechart span=30m count()")
    assert found["time"] is True and found["x"] == ["2026-12-21T11:00:00Z",
                                                    "2026-12-21T11:30:00Z"]
    assert found["series"][0]["values"] == [30, 0]
    # no number to draw
    found = draw(app, "bar", "* | stats values(eventName) as names by ecs.user.name")
    assert found["kind"] == "table" and "note" in found


def test_pie():
    app = app_with_events()
    found = draw(app, "pie", "* | stats count() by ecs.event.outcome")
    assert found == {"kind": "pie", "label": "count", "total": 30, "truncated": False,
                     "slices": [{"name": "success", "value": 24},
                                {"name": "failure", "value": 6}]}
    found = draw(app, "pie", "* | stats count() by ecs.source.ip", {"limit": 3})
    assert [item["name"] for item in found["slices"]] == [
        "198.51.100.0", "198.51.100.1", "Other"]
    assert found["slices"][2]["value"] == 14 and found["total"] == 30


def test_heatmap():
    app = app_with_events()
    found = draw(app, "heatmap", "* | timechart span=10m count() by eventName")
    assert found["kind"] == "heatmap" and found["time"] is True and found["span_seconds"] == 600
    assert len(found["x"]) == 6 and found["y"] == ["GetObject", "PutObject"]
    assert found["cells"] == [[0, 0, 5], [0, 1, 5], [1, 0, 5], [1, 1, 5], [2, 0, 5], [2, 1, 5]]
    assert found["min"] == 5 and found["max"] == 5
    found = draw(app, "heatmap", "* | stats count() by ecs.user.name, eventName "
                                 "| sort ecs.user.name, eventName")
    assert found["x"] == ["u0", "u1", "u2"] and found["y"] == ["GetObject", "PutObject"]
    assert len(found["cells"]) == 6 and found["time"] is False
    assert draw(app, "heatmap", "* | stats count() by eventName")["kind"] == "table"


def test_map_table():
    app = app_with_events()
    found = draw(app, "map-table", "* | stats count() by ecs.source.geo.country_iso_code")
    assert found == {
        "kind": "map-table", "label": "count",
        "code_column": "ecs.source.geo.country_iso_code", "total": 30, "max": 22,
        "truncated": False,
        "rows": [{"code": "NL", "value": 22, "share": 0.7333},
                 {"code": "US", "value": 8, "share": 0.2667}]}
    found = draw(app, "map-table", "* | stats count() as n by eventName, "
                                   "ecs.source.geo.country_iso_code")
    assert found["code_column"] == "ecs.source.geo.country_iso_code"
    assert [row["code"] for row in found["rows"]] == ["NL", "US"]


def test_empty_results_keep_their_shape():
    app = app_with_events()
    found = draw(app, "line", "eventName=Nope | timechart span=10m count()")
    assert len(found["x"]) == 6 and found["series"] == [{"name": "count", "values": [0] * 6}]
    found = draw(app, "bar", "eventName=Nope | stats count() by eventName")
    assert found["kind"] == "bar" and found["categories"] == []
    assert draw(app, "pie", "eventName=Nope | stats count() by eventName")["slices"] == []
    assert draw(app, "map-table", "eventName=Nope | stats count() by "
                                  "ecs.source.geo.country_iso_code")["rows"] == []
