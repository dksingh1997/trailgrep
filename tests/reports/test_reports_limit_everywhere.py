"""The row limit of a section is one number, applied once, before anything is drawn.

`limit` used to cut only the table behind a section. The chart, the number and the
table on the page were built from the whole result, so a chart drew groups past the
limit and a display option (`rows`, `limit`, `series_limit`) showed rows the limit had
left out. Every kind and every such option is held against the limit here: no format
of the report holds a row past it, and each says how many rows there were.
"""

import json

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.reports import model, render, summary
from trailgrep.reports.runner import Runner

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
USERS = 250
BY_USER = "* | stats count() by ecs.user.name | sort ecs.user.name"
#: The users a limit of 10 leaves out of a result sorted by name.
PAST = ["user%04d" % n for n in range(10, USERS)]
OPTIONS = [
    ("table", {}), ("table", {"rows": 100}), ("table", {"rows": 5000}),
    ("table", {"rows": 3}), ("table", {"limit": 200}),
    ("bar", {}), ("bar", {"limit": 200}), ("bar", {"limit": 200, "series_limit": 50}),
    ("bar", {"stacked": True, "limit": 50}),
    ("pie", {}), ("pie", {"limit": 200}), ("pie", {"rows": 5000, "limit": 100}),
    ("line", {"limit": 200}), ("area", {"limit": 200, "series_limit": 50}),
    ("stat", {}), ("stat", {"rows": 5000}),
]


def make(users=USERS):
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


def document(sections, app=None, fmt="csv"):
    body = model.clean({"name": "Users", "schedule": "daily 12:00", "format": fmt,
                        "range": {"start": "-1h", "end": "now"}, "sections": sections})
    return Runner(app or make()).document(request(), body, NOW, report_id="rep_1",
                                          ran_as="ana")


def every_format(found):
    return "\n".join(item["data"].decode("utf-8") for fmt in ("html", "csv", "json")
                     for item in render.render(found, fmt))


def one_block(found):
    return found["sections"][0]["blocks"][0]


@pytest.mark.parametrize("kind, options", OPTIONS,
                         ids=["%s %s" % (kind, json.dumps(options, sort_keys=True))
                              for kind, options in OPTIONS])
def test_no_kind_and_no_display_option_shows_a_row_past_the_limit(kind, options):
    found = document([{"title": "By user", "query": BY_USER, "kind": kind, "limit": 10,
                       "options": options}])
    block = one_block(found)
    assert block["status"] == "ok", block["error"]
    assert len(block["table"]["rows"]) == 10
    assert block["cut"] == {"kept": 10, "of": USERS, "at_least": False, "limit": 10,
                            "figure": True}
    text = every_format(found)
    assert "user0000" in text
    assert [name for name in PAST if name in text] == []
    # The data that is drawn holds nothing the kept rows do not hold.
    drawn = json.dumps(block["data"])
    assert [name for name in PAST if name in drawn] == []
    assert found["cut"] == 1 and found["errors"] == 0


@pytest.mark.parametrize("kind", ["bar", "pie"])
@pytest.mark.parametrize("options", [{}, {"limit": 3}, {"limit": 200}])
def test_what_a_chart_adds_up_is_the_rows_that_were_kept(kind, options):
    found = document([{"title": "By user", "query": BY_USER, "kind": kind, "limit": 10,
                       "options": options}])
    data = one_block(found)["data"]
    if kind == "pie":
        # One event for each of the ten users kept: "Other" adds up kept rows only.
        assert sum(item["value"] for item in data["slices"]) == 10
    else:
        # A bar chart draws its largest groups, of the ten that were kept.
        total = sum(value for item in data["series"] for value in item["values"] if value)
        assert total == len(data["categories"]) == min(10, options.get("limit", 7))
        assert data["truncated"] is (total < 10)


def test_the_table_on_the_page_shows_fewer_rows_when_asked_and_never_more():
    found = document([{"title": "By user", "query": BY_USER, "limit": 10,
                       "options": {"rows": 3}}])
    block = one_block(found)
    assert len(block["data"]["rows"]) == 3 and len(block["table"]["rows"]) == 10
    assert block["data"]["total_rows"] == USERS and block["table"]["total_rows"] == USERS
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert "Showing 3 of 250 rows. The CSV and JSON formats hold the first 10." in page
    found = document([{"title": "By user", "query": BY_USER, "limit": 10,
                       "options": {"rows": 5000}}])
    assert len(one_block(found)["data"]["rows"]) == 10
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert "Showing 10 of 250 rows. This part keeps no more rows than its limit" in page


@pytest.mark.parametrize("kind, words", [
    ("bar", "Drawn from the first 10 of 250 rows the query returned."),
    ("pie", "Drawn from the first 10 of 250 rows the query returned."),
    ("line", "Drawn from the first 10 of 250 rows the query returned."),
    # A number of a result with several rows is the first row's, whatever was kept.
    ("stat", "This number is from the first of the 250 rows the query returned.")])
def test_a_chart_and_a_number_say_from_how_many_rows_they_were_made(kind, words):
    found = document([{"title": "By user", "query": BY_USER, "kind": kind, "limit": 10}])
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert words in page
    names = [item["name"] for item in render.render(found, "csv")]
    assert names == ["01-by-user.csv", "02-by-user-rows-left-out.csv"]
    assert "10 of 250 rows" in summary.headline(found["sections"][0])


def test_a_chart_of_every_row_says_nothing_of_a_cut():
    found = document([{"title": "By user", "query": BY_USER, "kind": "bar", "limit": 5000}])
    block = one_block(found)
    assert block["cut"] is None and sorted(block["table"]) == ["columns", "rows"]
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert "Drawn from the first" not in page
    # Seven bars of 250 groups: the first the query returned, and the page says that.
    assert "A chart over names keeps the first groups the query returned" in page
    assert "Only the largest groups are drawn." not in page
    assert found["cut"] == 0


def test_a_time_chart_that_is_cut_draws_no_bucket_it_did_not_keep():
    query = "* | timechart span=1m count()"
    whole = one_block(document([{"title": "Over time", "query": query, "kind": "line"}]))
    assert whole["cut"] is None and len(whole["data"]["x"]) == 60     # the hour, filled
    assert sum(value for value in whole["data"]["series"][0]["values"] if value) == USERS
    found = document([{"title": "Over time", "query": query, "kind": "line", "limit": 2}])
    block = one_block(found)
    assert len(block["table"]["rows"]) == 2 and block["cut"]["kept"] == 2
    assert block["cut"]["of"] > 2 and block["cut"]["figure"] is True
    # Not an hour of buckets with two filled: a bucket that was cut is not drawn as empty.
    assert len(block["data"]["x"]) == 2
    assert block["data"]["x"] == [row[0] for row in block["table"]["rows"]]


@pytest.mark.parametrize("options", [{}, {"rows": 100}, {"rows": 5000}, {"limit": 200}])
def test_events_keep_the_limit_and_say_how_many_match(options):
    found = document([{"title": "Events", "query": "*", "limit": 10, "options": options}])
    block = one_block(found)
    assert len(block["data"]["rows"]) == 10 and len(block["table"]["rows"]) == 10
    assert block["table"]["total_rows"] == USERS and block["table"]["truncated"] is True
    assert "at_least" not in block["table"]
    assert block["cut"] == {"kept": 10, "of": USERS, "at_least": False, "limit": 10,
                            "figure": False}
    assert block["meta"]["more"] is True and block["meta"]["matched"] == USERS
    assert len(render.render(found, "csv")) == 2


@pytest.mark.parametrize("kind", ["table", "bar", "pie", "stat"])
@pytest.mark.parametrize("limit, cut", [(USERS, None), (USERS + 1, None),
                                        (USERS - 1, (USERS - 1, USERS))])
def test_exactly_the_limit_is_whole_and_one_row_more_is_cut(kind, limit, cut):
    found = document([{"title": "By user", "query": BY_USER, "kind": kind, "limit": limit}])
    block = one_block(found)
    if cut is None:
        assert block["cut"] is None and sorted(block["table"]) == ["columns", "rows"]
        assert len(render.render(found, "csv")) == 1
    else:
        assert (block["cut"]["kept"], block["cut"]["of"]) == cut
        assert block["table"]["total_rows"] == USERS
        assert len(block["table"]["rows"]) == USERS - 1
        assert len(render.render(found, "csv")) == 2


def test_no_rows_is_whole():
    found = document([{"title": "None", "query": "nomatch | stats count() by ecs.user.name",
                       "kind": kind, "limit": 1} for kind in ("table", "bar", "pie")])
    assert found["cut"] == 0 and found["errors"] == 0 and found["incomplete"] == 0
    assert all(section["blocks"][0]["cut"] is None for section in found["sections"])


def test_a_limit_past_the_most_a_section_keeps_is_not_passed_on():
    app = make()
    asked = []
    plain = app.query

    def query(request, text, **rest):
        asked.append(rest.get("limit"))
        return plain(request, text, **rest)
    app.query = query
    # A stored report is read as it is: a limit that was never checked is held all the same.
    body = {"name": "Users", "range": {"start": "-1h", "end": "now"}, "sections": [
        {"id": "sec_%02d" % place, "title": "T", "query": BY_USER, "kind": "table",
         "limit": limit}
        for place, limit in enumerate([10 ** 9, 0, None, "many", True, -3, 7])]}
    found = Runner(app).document(request(), body, NOW)
    assert asked == [model.MAX_ROWS, model.DEFAULT_ROWS, model.DEFAULT_ROWS,
                     model.DEFAULT_ROWS, model.DEFAULT_ROWS, model.DEFAULT_ROWS, 7]
    assert [len(section["blocks"][0]["table"]["rows"]) for section in found["sections"]] == [
        USERS, 100, 100, 100, 100, 100, 7]
    from trailgrep.reports.runner import section_limit
    assert section_limit({"limit": model.MAX_ROWS + 1}) == model.MAX_ROWS


class Answer(object):
    def __init__(self, columns=None, rows=None, events=None, **meta):
        self.columns, self.rows, self.events, self.meta = columns, rows, events, meta


def test_held_is_the_one_place_the_rows_are_cut():
    from trailgrep.reports.runner import Held
    table = Held(Answer(columns=["a"], rows=[[n] for n in range(5)]), 3)
    assert table.rows == [[0], [1], [2]] and table.events is None
    assert table.cut == {"kept": 3, "of": 5, "at_least": False, "limit": 3, "figure": True}
    assert Held(Answer(columns=["a"], rows=[[1], [2], [3]]), 3).cut is None
    assert Held(Answer(columns=["a"], rows=[]), 3).cut is None
    stopped = Held(Answer(columns=["a"], rows=[[n] for n in range(5)], partial=True), 3)
    assert stopped.cut["at_least"] is True and stopped.cut["of"] == 5
    counted = Held(Answer(events=[{"n": n} for n in range(3)], more=True, exact=True,
                          matched=40), 3)
    assert counted.cut == {"kept": 3, "of": 40, "at_least": False, "limit": 3,
                           "figure": False}
    # More match and the engine did not count them: at least one more than was kept.
    unknown = Held(Answer(events=[{"n": n} for n in range(3)], more=True, exact=False,
                          matched=3), 3)
    assert unknown.cut == {"kept": 3, "of": 4, "at_least": True, "limit": 3, "figure": False}
    # More events than the limit in the answer itself are cut here too.
    long = Held(Answer(events=[{"n": n} for n in range(9)], more=False, exact=True,
                       matched=9), 3)
    assert len(long.events) == 3 and (long.cut["kept"], long.cut["of"]) == (3, 9)
    assert Held(Answer(events=[{"n": 1}], more=False, exact=True, matched=1), 3).cut is None
