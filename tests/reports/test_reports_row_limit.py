"""A report section keeps at most its `limit` of rows, in every format.

`limit` on a query caps the events it returns. A table (`stats ... by`, `fields`, `sort`)
comes back whole, so a section over a field with many values wrote every group to the
CSV and JSON formats: 250 rows under a limit of 10. The cut is the section's, and each
format says when rows were left out.
"""

import csv
import io
import json

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.reports import model, render, summary
from trailgrep.reports.runner import Runner, kept

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
BY_USER = "* | stats count() by ecs.user.name | sort ecs.user.name"


def make(users=250):
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", [
        {"_time": "2026-12-21T11:%02d:%02d.000Z" % (n // 60 % 60, n % 60),
         "ecs": {"user": {"name": "user%04d" % n}}} for n in range(users)])
    return app


def request():
    found = Request.build("POST", "/v1/reports/run")
    found.principal = Principal.system()
    found.access = AllowAll(found.principal)
    return found


def document(sections, app=None):
    body = model.clean({"name": "Users", "schedule": "daily 12:00", "format": "csv",
                        "range": {"start": "-1h", "end": "now"}, "sections": sections})
    return Runner(app or make()).document(request(), body, NOW, report_id="rep_1",
                                          ran_as="ana")


def csv_rows(item):
    return list(csv.reader(io.StringIO(item["data"].decode("utf-8"))))


@pytest.mark.parametrize("kind", ["table", "bar", "pie"])
@pytest.mark.parametrize("query", [BY_USER, "* | stats count() by ecs.user.name",
                                   "* | fields ecs.user.name"])
def test_a_table_keeps_no_more_rows_than_the_sections_limit(kind, query):
    found = document([{"title": "By user", "query": query, "kind": kind, "limit": 10}])
    table = found["sections"][0]["blocks"][0]["table"]
    assert len(table["rows"]) == 10
    assert table["total_rows"] == 250 and table["truncated"] is True
    files = render.render(found, "csv")
    assert len(csv_rows(files[0])) == 1 + 10
    parsed = json.loads(render.render(found, "json")[0]["data"].decode("utf-8"))
    kept_rows = parsed["sections"][0]["blocks"][0]["table"]
    assert len(kept_rows["rows"]) == 10
    assert kept_rows["total_rows"] == 250 and kept_rows["truncated"] is True


def test_the_rows_kept_are_the_first_in_the_order_of_the_query():
    found = document([{"title": "By user", "query": BY_USER, "limit": 3}])
    rows = found["sections"][0]["blocks"][0]["table"]["rows"]
    assert [row[0] for row in rows] == ["user0000", "user0001", "user0002"]


def test_the_csv_archive_says_how_many_rows_were_left_out():
    found = document([{"title": "By user", "query": BY_USER, "limit": 10},
                      {"title": "All", "query": "* | count", "kind": "stat"}])
    files = render.render(found, "csv")
    assert [item["name"] for item in files] == [
        "01-by-user.csv", "02-by-user-rows-left-out.csv", "03-all.csv"]
    assert files[1]["data"] == b"rows_kept,rows_returned,rows_left_out\r\n10,250,240\r\n"
    assert files[2]["data"] == b"count\r\n250\r\n"


def test_the_page_says_the_rows_are_in_no_format_and_not_that_the_others_hold_them():
    found = document([{"title": "By user", "query": BY_USER, "limit": 10}])
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert "Showing 10 of 250 rows." in page
    assert "keeps no more rows than its limit, in any format" in page
    assert "hold every row the query returned" not in page


def test_the_data_under_a_chart_says_what_the_other_formats_hold():
    found = document([{"title": "By user", "query": BY_USER, "kind": "bar", "limit": 120}])
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    # The page shows 100 rows of the data, the files hold the 120 the section keeps.
    assert "Showing 100 of 250 rows. The CSV and JSON formats hold the first 120." in page
    assert "hold every row the query returned" not in page


def test_a_table_within_the_limit_is_as_it_was():
    found = document([{"title": "By user", "query": BY_USER, "kind": "bar", "limit": 5000}])
    table = found["sections"][0]["blocks"][0]["table"]
    assert len(table["rows"]) == 250 and sorted(table) == ["columns", "rows"]
    files = render.render(found, "csv")
    assert [item["name"] for item in files] == ["01-by-user.csv"]
    assert len(csv_rows(files[0])) == 1 + 250
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert "Showing 100 of 250 rows. The CSV and JSON formats hold every row the query " \
           "returned." in page


def test_no_section_keeps_more_than_the_most_a_limit_can_be():
    found = document([{"title": "By user", "query": BY_USER, "limit": model.MAX_ROWS}],
                     app=make(users=model.MAX_ROWS + 200))
    table = found["sections"][0]["blocks"][0]["table"]
    assert len(table["rows"]) == model.MAX_ROWS == 5000
    assert table["total_rows"] == 5200
    files = render.render(found, "csv")
    assert len(csv_rows(files[0])) == 1 + 5000
    assert files[1]["data"].endswith(b"5000,5200,200\r\n")


def test_the_summary_line_says_of_how_many_rows():
    found = document([{"title": "By user", "query": BY_USER, "limit": 10},
                      {"title": "Few", "query": BY_USER, "limit": 5000}])
    assert summary.headline(found["sections"][0]) == "By user: 10 of 250 rows"
    assert summary.headline(found["sections"][1]) == "Few: 250 rows"


def test_events_are_capped_by_the_query_and_say_how_many_match():
    # The query returns ten events and counts the 250 that match: the section says so,
    # where it used to give the ten as if they were all.
    found = document([{"title": "Events", "query": "*", "limit": 10}])
    table = found["sections"][0]["blocks"][0]["table"]
    assert len(table["rows"]) == 10
    assert table["total_rows"] == 250 and table["truncated"] is True
    assert summary.headline(found["sections"][0]) == "Events: 10 of 250 rows"


def test_kept_leaves_a_short_table_alone_and_copies_a_long_one():
    short = {"columns": ["a"], "rows": [[1], [2]]}
    assert kept(short, 2) == short
    long = {"columns": ["a"], "rows": [[1], [2], [3]]}
    assert kept(long, 2) == {"columns": ["a"], "rows": [[1], [2]], "total_rows": 3,
                             "truncated": True}
    assert len(long["rows"]) == 3
