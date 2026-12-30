"""A figure of a report over events behind a stage is what the query returns, or it says
that it is a lower bound.

The reported shapes: 300 events, a section `* | where n >= 10` shown as a single number
with the default limit of 100 rows. The report printed 100 where 290 events pass the
stage, and the run was delivered as complete in every respect but its rows. And a
section `* | where n >= 290` with `limit: 5` said "5 of 300 rows" where the query
returns 10.

The cause was one: the engine's count of the filter (`meta.matched`) was read as the
size of the result. Behind a stage it is what the filter matched before `where`,
`dedup` or `head` took events away. The section now asks the query for its count
(`... | count`). That count is the number printed and the second number of "N of M
rows"; when it cannot be had, the figure is a lower bound, the part is `incomplete`
with the code `lower_bound`, the run is `failed` and nothing is sent.
"""

import csv
import io
import json

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.reports import summary
from trailgrep.reports.service import ReportService
from test_reports_service import NOW, Clock, Wire, caller, mail_sink

HOUR = {"start": "-1h", "end": "now"}
QUERY = "* | where n >= 10"


def events(count):
    """`count` events in the hour before NOW, numbered `n` from 0."""
    return [{"_time": "2026-12-21T11:%02d:%02d.000Z" % (n // 60 % 60, n % 60),
             "_type": "okta:system", "n": n,
             "ecs": {"user": {"name": "user%04d" % n}}} for n in range(count)]


def make(count=300, counting=None):
    """An app with `count` events in the last hour. `counting` stands in for the query
    that counts (`... | count`): it gets the plain answer and returns what the section
    is given, or raises. `asked` lists every query text that was run."""
    clock = Clock()
    app = FakeApp(now=clock)
    app.clock = clock
    app.engine.add("main", events(count))
    plain = app.query
    asked = []

    def query(request, text, start=None, end=None, limit=100, max_scan=None, source="api",
              after=None):
        asked.append(text)
        found = plain(request, text, start=start, end=end, limit=limit, max_scan=max_scan,
                      source=source, after=after)
        if counting is not None and text.endswith("| count"):
            return counting(found)
        return found
    app.query = query
    wire = Wire()
    service = ReportService(app, transport=wire)
    app.services["reports"] = service
    return app, service, wire, asked


def body_of(app, query, kind="stat", fmt="json", **section):
    mail_sink(app)
    return {"name": "Sign-in review", "schedule": "daily 08:00", "timezone": "UTC",
            "format": fmt, "range": dict(HOUR),
            "delivery": {"type": "email", "sink": "mail"},
            "sections": [dict({"title": "Failed sign-ins", "query": query, "kind": kind},
                              **section)]}


def ran(query, kind="stat", fmt="json", count=300, counting=None, **section):
    app, service, wire, asked = make(count, counting)
    record = service.create(body_of(app, query, kind, fmt, **section))
    run = service.run_now(caller(app), record.id)
    return app, service, record, run, wire, asked


def kept_files(service, run):
    return {item["name"]: item["data"].decode("utf-8") for item in service.log.files(run["id"])}


def only_block(service, run):
    return json.loads(next(iter(kept_files(service, run).values())))["sections"][0][
        "blocks"][0]


def line_of(app, service, record):
    found = service.runner.document(caller(app), record.body, NOW)
    return summary.headline(found["sections"][0])


def test_the_query_counts_290_events_when_it_is_asked_to():
    """The same events, counted in the query: 290 of the 300 pass the stage."""
    _, service, _, run, _, _ = ran(QUERY + " | count")
    assert only_block(service, run)["data"]["value"] == 290
    assert run["status"] == "delivered" and run["complete"] is True


@pytest.mark.parametrize("query, passing", [
    ("* | where n >= 10", 290),
    ("* | sort -n", 300),
    ("* | eval m=n*2", 300),
    ("* | dedup ecs.user.name", 300),
    ("* | sort -n | head 250", 250),
])
def test_a_number_over_events_behind_a_stage_is_what_the_query_returns(query, passing):
    """A reader takes the number for the failed sign-ins of the period. It is how many
    events the query returns, not the 100 rows the section keeps by default."""
    app, service, record, run, wire, _ = ran(query)
    block = only_block(service, run)
    assert block["data"]["value"] == passing
    assert "at_least" not in block["data"] and block["incomplete"] is None
    assert block["cut"] == {"kept": 100, "of": passing, "at_least": False, "limit": 100,
                            "figure": False}
    assert run["status"] == "delivered" and run["incomplete"] == []
    assert len(wire.requests) == 1
    assert line_of(app, service, record) == "Failed sign-ins: %s" % format(passing, ",")


def test_the_page_prints_the_number_the_query_returns():
    _, service, _, run, _, _ = ran(QUERY, fmt="html")
    (page,) = kept_files(service, run).values()
    assert '<div class="stat-value">290</div>' in page
    assert '<div class="stat-value">100</div>' not in page and "Incomplete:" not in page


def test_rows_left_out_behind_a_stage_are_counted_from_what_the_query_returns():
    """Ten events pass `where n >= 290` and the section keeps five: "5 of 10 rows", not
    "5 of 300", which is what the filter matched before the stage."""
    app, service, record, run, _, _ = ran("* | where n >= 290", kind="table", fmt="csv",
                                         limit=5)
    (cut,) = run["cut"]
    assert (cut["kept"], cut["of"], cut["at_least"]) == (5, 10, False)
    notice = [text for name, text in sorted(kept_files(service, run).items())
              if "rows-left-out" in name]
    assert [list(csv.reader(io.StringIO(text)))[1] for text in notice] == [["5", "10", "5"]]
    assert run["status"] == "delivered" and run["complete"] is False
    assert line_of(app, service, record) == "Failed sign-ins: 5 of 10 rows"


@pytest.mark.parametrize("fmt, words", [
    ("html", "Showing 5 of 10 rows."),
    ("json", '"total_rows": 10'),
])
def test_every_format_gives_the_same_two_numbers(fmt, words):
    _, service, _, run, _, _ = ran("* | where n >= 290", kind="table", fmt=fmt, limit=5)
    (text,) = kept_files(service, run).values()
    assert words in text and "of 300" not in text and '"total_rows": 300' not in text
    assert "at least" not in text and '"at_least": true' not in text
    assert run["cut"][0]["of"] == 10


def _no_answer(found):
    raise RuntimeError("the count could not be run")


def _stopped_early(found):
    found.meta["partial"] = True
    found.meta["notes"] = list(found.meta.get("notes") or []) + [
        "Read the newest 150 of 300 matching events (the scan limit is 150)"]
    found.rows = [[140]]
    return found


def _not_a_number(found):
    found.rows = [["many"]]
    return found


@pytest.mark.parametrize("counting", [_no_answer, _stopped_early, _not_a_number])
@pytest.mark.parametrize("fmt", ["json", "html", "csv"])
def test_a_number_whose_count_cannot_be_had_fails_the_run_and_every_format_says_so(
        counting, fmt):
    """The count failed, stopped before it had read every event, or was no number: the
    number printed is the rows that were kept, so the part says that it is a lower
    bound, the run is `failed` and nothing is sent."""
    app, service, record, run, wire, _ = ran(QUERY, fmt=fmt, counting=counting)
    assert run["status"] == "failed" and run["complete"] is False
    assert [part["code"] for part in run["incomplete"]] == ["lower_bound"]
    assert "Failed sign-ins" in run["error"] and "returns more" in run["error"]
    assert wire.requests == []
    files = kept_files(service, run)
    if fmt == "json":
        block = json.loads(next(iter(files.values())))["sections"][0]["blocks"][0]
        assert block["incomplete"]["code"] == "lower_bound"
        assert block["data"]["value"] == 100 and block["data"]["at_least"] is True
        assert block["cut"]["at_least"] is True and block["cut"]["of"] != 300
    elif fmt == "html":
        (page,) = files.values()
        assert "Incomplete:" in page and "returns more" in page
    else:
        marks = [text for name, text in files.items() if "incomplete" in name]
        assert len(marks) == 1 and "lower_bound" in marks[0]
    assert line_of(app, service, record).endswith(
        "incomplete (the query did not read every matching event)")


def test_rows_whose_count_cannot_be_had_are_at_least_one_more_than_were_kept():
    """A list is no failure when it keeps its limit, and it never gives the filter's
    count as the rows it left out: "5 of at least 6 rows"."""
    app, service, record, run, wire, _ = ran("* | where n >= 290", kind="table", fmt="csv",
                                            limit=5, counting=_no_answer)
    (cut,) = run["cut"]
    assert (cut["kept"], cut["of"], cut["at_least"]) == (5, 6, True)
    assert run["status"] == "delivered" and len(wire.requests) == 1
    notice = [text for name, text in kept_files(service, run).items()
              if "rows-left-out" in name]
    assert list(csv.reader(io.StringIO(notice[0]))) == [
        ["rows_kept", "rows_returned_at_least", "rows_left_out_at_least"], ["5", "6", "1"]]
    assert line_of(app, service, record) == "Failed sign-ins: 5 of at least 6 rows"


@pytest.mark.parametrize("query, count, value", [
    ("* | where n >= 200", 300, 100),      # exactly as many as the limit keeps
    ("* | where n >= 250", 300, 50),       # fewer
    ("* | where n >= 900", 300, 0),        # none
    ("* | where n >= 0", 0, 0),            # no event in the period at all
])
def test_a_result_the_limit_does_not_cut_is_not_counted_again(query, count, value):
    app, service, record, run, _, asked = ran(query, count=count)
    block = only_block(service, run)
    assert block["data"]["value"] == value and block["cut"] is None
    assert run["status"] == "delivered" and run["complete"] is True
    assert asked == [query]


def test_a_query_that_returns_as_many_events_as_the_limit_keeps_is_not_cut():
    """`head 100` under a limit of 100: the query says that more match its filter, its
    count says that it returns 100, and 100 are kept. Nothing is left out."""
    _, service, _, run, _, asked = ran("* | sort -n | head 100", kind="table")
    assert run["cut"] == [] and run["complete"] is True and run["status"] == "delivered"
    assert only_block(service, run)["cut"] is None
    _, service, _, run, _, asked = ran("* | head 100", kind="table")
    assert run["cut"] == [] and run["complete"] is True
    assert asked == ["* | head 100", "* | head 100 | count"]


def test_a_filter_without_a_stage_keeps_the_engines_count_and_is_asked_once():
    """The engine counted the filter itself: that is the number, and no second query."""
    _, service, _, run, _, asked = ran("*")
    block = only_block(service, run)
    assert block["data"]["value"] == 300 and block["cut"]["of"] == 300
    assert block["cut"]["at_least"] is False and asked == ["*"]
    assert run["status"] == "delivered"


def test_preview_gives_the_number_the_run_gives():
    app, service, _, _ = make()
    found = service.preview(caller(app), body_of(app, QUERY))
    block = json.loads(found["files"][0]["text"])["sections"][0]["blocks"][0]
    assert block["data"]["value"] == 290 and found["errors"] == 0
    assert found["cut"][0]["of"] == 290 and found["incomplete"] == []


def test_a_scheduled_run_gives_the_number_too():
    app, service, wire, _ = make()
    record = service.create(body_of(app, QUERY))
    app.clock.now = NOW + 20 * 3600 + 30.0          # Tuesday 08:00:30, the first slot
    app.engine.add("main", [dict(event, _time=event["_time"].replace("12-21T11", "12-22T07"))
                            for event in events(300)])
    (run,) = service.tick()
    assert run["trigger"] == "schedule" and run["status"] == "delivered"
    assert only_block(service, run)["data"]["value"] == 290
    assert len(wire.requests) == 1
