"""Rendering a report document: HTML with inline SVG, CSV per part, JSON, the zip."""

import csv
import io
import json
import zipfile

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.reports import model, render, svg
from trailgrep.reports.runner import Runner, first_failure, table_of

NOW = 1797854400.0   # 2026-12-21T12:00:00Z


def make():
    app = FakeApp(now=lambda: NOW)
    events = []
    for minute in range(30):
        events.append({
            "_time": "2026-12-21T11:%02d:00.000Z" % minute, "_type": "okta:system",
            "ecs": {"event": {"action": "user-login" if minute % 2 else "mfa-reset",
                              "outcome": "failure" if minute % 5 == 0 else "success"},
                    "user": {"name": "user%d" % (minute % 4)},
                    "source": {"ip": "198.51.100.%d" % (minute % 3 + 1)}}})
    app.engine.add("main", events)
    return app


def request():
    found = Request.build("POST", "/v1/reports/run")
    found.principal = Principal.system()
    found.access = AllowAll(found.principal)
    return found


SECTIONS = [
    {"title": "Events", "query": "* | count", "kind": "stat"},
    {"title": "By action", "query": "* | stats count() by ecs.event.action", "kind": "bar"},
    {"title": "Over time", "query": "* | timechart span=10m count() by ecs.event.outcome",
     "kind": "line"},
    {"title": "Columns", "query": "* | timechart span=10m count()", "kind": "bar"},
    {"title": "Share", "query": "* | stats count() by ecs.user.name", "kind": "pie"},
    {"title": "Rows", "query": "ecs.event.outcome=failure | fields ecs.user.name, ecs.source.ip",
     "kind": "table"},
]


def document(sections=None, fmt="html", app=None, **extra):
    body = {"name": "Sign-in review", "schedule": "daily 12:00", "format": fmt,
            "range": {"start": "-1h", "end": "now"}, "sections": sections or SECTIONS}
    body.update(extra)
    cleaned = model.clean(body)
    return Runner(app or make()).document(request(), cleaned, NOW, report_id="rep_1",
                                          ran_as="ana"), cleaned


def test_the_same_inputs_give_the_same_bytes_in_every_format():
    for fmt in ("html", "csv", "json"):
        first, _ = document(fmt=fmt)
        second, _ = document(fmt=fmt)
        one, two = render.render(first, fmt), render.render(second, fmt)
        assert [item["name"] for item in one] == [item["name"] for item in two]
        assert [item["data"] for item in one] == [item["data"] for item in two], fmt
        assert render.bundle(one, "x") == render.bundle(two, "x")


def test_the_document_holds_no_clock_reading_or_timing():
    found, _ = document()
    text = json.dumps(found, sort_keys=True)
    assert found["generated_at"] == "2026-12-21T12:00:00Z"
    assert found["period"] == {"start": "2026-12-21T11:00:00Z", "end": "2026-12-21T12:00:00Z"}
    assert '"ms"' not in text and "cached" not in text


def test_html_is_one_self_contained_file():
    found, _ = document()
    files = render.render(found, "html")
    assert [item["name"] for item in files] == ["sign-in-review-20261221-1200.html"]
    assert files[0]["content_type"] == "text/html; charset=utf-8"
    page = files[0]["data"].decode("utf-8")
    assert page.startswith("<!DOCTYPE html>") and page.rstrip().endswith("</html>")
    for outside in ("<script", "<link", "<img", "src=", "@import", "url("):
        assert outside not in page
    assert "http" not in page and "xmlns" not in page   # no address at all, not even a name
    assert page.count("<svg") == 4                      # bar, line, columns, shares
    assert "<h1>Sign-in review</h1>" in page
    assert "Run as ana, and limited to what that account may read" in page
    assert "Period: 2026-12-21T11:00:00Z to 2026-12-21T12:00:00Z (UTC)" in page
    assert '<div class="stat-value">30</div>' in page
    assert 'class="legend"' in page                     # two outcomes: a legend is shown
    assert page.count("<details>") == 4                 # the data under each chart


def test_text_from_logs_is_escaped_everywhere():
    app = FakeApp(now=lambda: NOW)
    nasty = '<script>alert(1)</script>"&'
    app.engine.add("main", [{"_time": "2026-12-21T11:30:00.000Z",
                             "ecs": {"user": {"name": nasty}}}] * 2)
    sections = [{"title": nasty, "query": "* | stats count() by ecs.user.name", "kind": kind}
                for kind in ("bar", "pie", "table")]
    found, _ = document(sections, app=app, name=nasty, description=nasty)
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert "<script" not in page and "alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;&quot;&amp;" in page


def test_csv_is_one_file_per_part_and_guards_against_formulas():
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", [
        {"_time": "2026-12-21T11:30:00.000Z", "ecs": {"user": {"name": "=HYPERLINK(1)"}}},
        {"_time": "2026-12-21T11:31:00.000Z", "ecs": {"user": {"name": "@sum"}}},
        {"_time": "2026-12-21T11:32:00.000Z", "ecs": {"user": {"name": "ana, \"a\""}}}])
    found, _ = document([{"title": "Users", "query": "* | stats count() by ecs.user.name"},
                         {"title": "Users", "query": "* | count", "kind": "stat"}], app=app)
    files = render.render(found, "csv")
    assert [item["name"] for item in files] == ["01-users.csv", "02-users.csv"]
    rows = list(csv.reader(io.StringIO(files[0]["data"].decode("utf-8"))))
    assert rows[0] == ["ecs.user.name", "count"]
    assert sorted(row[0] for row in rows[1:]) == ["'=HYPERLINK(1)", "'@sum", 'ana, "a"']
    assert all(row[1] == "1" for row in rows[1:])        # numbers stay numbers
    assert files[1]["data"] == b"count\r\n3\r\n"
    name, content_type, data = render.bundle(files, "users-20261221-1200")
    assert name == "users-20261221-1200.zip" and content_type == "application/zip"
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert archive.namelist() == ["01-users.csv", "02-users.csv"]
        assert archive.read("02-users.csv") == b"count\r\n3\r\n"
        assert {item.date_time for item in archive.infolist()} == {(1980, 1, 1, 0, 0, 0)}


def test_json_is_the_document_with_sorted_keys():
    found, _ = document(fmt="json")
    files = render.render(found, "json")
    assert files[0]["name"] == "sign-in-review-20261221-1200.json"
    parsed = json.loads(files[0]["data"].decode("utf-8"))
    assert parsed["report"]["name"] == "Sign-in review" and parsed["errors"] == 0
    assert [section["title"] for section in parsed["sections"]] == [
        item["title"] for item in SECTIONS]
    assert parsed["sections"][0]["blocks"][0]["data"]["value"] == 30
    assert files[0]["data"] == (json.dumps(found, sort_keys=True, indent=1,
                                           ensure_ascii=False) + "\n").encode("utf-8")


def test_a_part_that_fails_is_shown_in_its_place_and_counted():
    sections = [{"title": "Fine", "query": "* | count", "kind": "stat"},
                {"title": "Broken", "query": "* | lookup no_such_table ecs.user.name"}]
    found, _ = document(sections)
    assert found["errors"] == 1
    failed = first_failure(found)
    assert failed["where"] == "Broken" and failed["message"]
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert "One part of this report could not be run" in page
    assert "This part could not be run:" in page
    assert '<div class="stat-value">30</div>' in page      # the other part still ran
    files = render.render(found, "csv")
    assert files[1]["name"] == "02-broken.csv"
    assert files[1]["data"].startswith(b"error\r\n")


def test_an_empty_period_says_so_instead_of_drawing_an_empty_chart():
    found, _ = document([{"title": "Nothing", "query": "nomatch | timechart span=10m count()",
                          "kind": "line"}])
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert "<svg" not in page and "No rows in this period." in page


def test_charts_use_at_most_eight_series_and_say_what_was_left_out():
    names = ["s%02d" % number for number in range(11)]
    series = [{"name": name, "values": [number + 1, number + 2]}
              for number, name in enumerate(names)]
    block = {"id": "b", "title": "Many", "status": "ok", "kind": "line",
             "data": {"kind": "line", "x": ["2026-12-21T11:00:00Z", "2026-12-21T11:10:00Z"],
                      "series": series, "span_seconds": 600, "time": True}}
    drawn = render._chart(block)
    assert drawn.count("<polyline") == svg.MAX_SERIES
    assert "3 more series are not drawn" in drawn
    assert 'class="l9"' not in drawn


def test_svg_numbers_are_stable_text():
    assert svg.number(1234567) == "1,234,567" and svg.number(2.50) == "2.5"
    assert svg.number(None) == "\u2013" and svg.compact(1500000) == "1.5M"
    drawn = svg.hbars(["a", "b"], [{"name": "count", "values": [3, 1]}], "t", shares=True)
    assert drawn == svg.hbars(["a", "b"], [{"name": "count", "values": [3, 1]}], "t",
                              shares=True)
    assert "75%" in drawn and "25%" in drawn


def test_table_of_covers_every_shape():
    assert table_of({"kind": "stat", "label": "count", "value": 3}) == {
        "columns": ["count"], "rows": [[3]]}
    assert table_of({"kind": "pie", "label": "n", "slices": [{"name": "a", "value": 2}]}) == {
        "columns": ["name", "n"], "rows": [["a", 2]]}
    assert table_of({"kind": "bar", "categories": ["a"], "x_label": "user",
                     "series": [{"name": "n", "values": [4]}]}) == {
        "columns": ["user", "n"], "rows": [["a", 4]]}
    assert table_of({"kind": "line", "x": ["t1", "t2"], "time": True,
                     "series": [{"name": "n", "values": [1, 2]}]}) == {
        "columns": ["_time", "n"], "rows": [["t1", 1], ["t2", 2]]}


def test_an_unknown_format_is_refused():
    found, _ = document()
    with pytest.raises(ValueError):
        render.render(found, "pdf")
