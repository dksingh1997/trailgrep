"""A report that does not hold all of what was asked for is never a plain success.

The reported shape: eight events match, the report holds two, the run records no failure
and the CSV carries no warning. Two things lead there, and each has its rule.

- The query did not read every matching event: the scan limit, a read of the engine
  that stopped early, a page that came back short, segments left out because their
  publication could not be verified, a list of groups that was cut. The figures are a
  lower bound, so the run is `failed`: the output is kept and marked, nothing is sent.
- The section kept its `limit` of rows and the query returned more. That is what the
  limit is for, so the run is sent, and the run record, the message, the page, the CSV
  archive and the JSON all say "2 of 8 rows".
"""

import csv
import email
import io
import json
from email import policy

import pytest

from trailgrep.api.router import Router
from trailgrep.api.routes import reports as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.dashboards.service import create as dashboards
from trailgrep.query.result import Result, new_meta
from trailgrep.reports import render, summary
from trailgrep.reports.runner import failures, first_failure
from trailgrep.reports.service import ReportService
from test_reports_service import NOW, Clock, Wire, caller, mail_sink

HOUR = {"start": "-1h", "end": "now"}
SCAN_NOTE = "Read the newest 2 of 8 matching events (the scan limit is 2)"
WORDS = "The result does not cover every matching event"


def events(count):
    return [{"_time": "2026-12-21T11:%02d:%02d.000Z" % (n // 60 % 60, n % 60),
             "_type": "okta:system", "ecs": {"user": {"name": "user%04d" % n}}}
            for n in range(count)]


def make(count=8, scan=None, answer=None):
    """An app with `count` events in the last hour. `scan`: every query stops at that
    many events read, as at the server's scan limit. `answer`: every query returns this
    result, for the answers of the engine that a test cannot provoke."""
    clock = Clock()
    app = FakeApp(now=clock)
    app.engine.add("main", events(count))
    plain = app.query

    def query(request, text, start=None, end=None, limit=100, max_scan=None, source="api",
              after=None):
        if answer is not None:
            return answer
        return plain(request, text, start=start, end=end, limit=limit,
                     max_scan=scan if scan is not None else max_scan, source=source,
                     after=after)
    app.query = query
    wire = Wire()
    service = ReportService(app, transport=wire)
    app.services["reports"] = service
    return app, service, clock, wire


def report(sections, **changes):
    body = {"name": "Sign-in review", "schedule": "daily 08:00", "timezone": "UTC",
            "format": "csv", "range": dict(HOUR), "sections": sections}
    body.update(changes)
    return body


def mailed(app, sections, **changes):
    mail_sink(app)
    return report(sections, delivery={"type": "email", "sink": "mail"}, **changes)


def kept_files(service, run):
    return {item["name"]: item["data"].decode("utf-8") for item in service.log.files(run["id"])}


def rows_of(text):
    return list(csv.reader(io.StringIO(text)))


def stopped(notes, rows=2, table=False, **meta):
    """The answer of a query whose read stopped early, as the executor gives it."""
    said = dict(new_meta(), partial=True, exact=False, more=True, matched=rows, scanned=rows,
                notes=list(notes))
    said.update(meta)
    if table:
        return Result(columns=["ecs.user.name", "count"],
                      rows=[["user%04d" % n, 1] for n in range(rows)], meta=said)
    return Result(events=events(rows), meta=said)


# -- the query did not read every matching event ---------------------------------------------

@pytest.mark.parametrize("fmt", ["html", "csv", "json"])
def test_two_of_eight_events_at_the_scan_limit_is_a_failed_run_and_is_not_sent(fmt):
    app, service, _, wire = make(scan=2)
    record = service.create(mailed(app, [{"title": "Events", "query": "*"}], format=fmt))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["errors"] == 1 and run["complete"] is False
    assert run["error"].startswith("Events: " + WORDS) and SCAN_NOTE in run["error"]
    assert [(part["id"], part["title"], part["code"]) for part in run["incomplete"]] == [
        ("sec_01", "Events", "partial_result")]
    assert SCAN_NOTE in run["incomplete"][0]["message"]
    assert wire.requests == [] and run["delivery"] is None
    # The output is kept, so that the part can be read, and every file of it is marked.
    files = kept_files(service, run)
    if fmt == "html":
        (page,) = files.values()
        assert "Incomplete: " + WORDS in page and SCAN_NOTE in page
        assert "One part of this report does not cover every matching event" in page
        assert "Showing 2 of at least 8 rows." in page
    elif fmt == "csv":
        assert sorted(files) == ["01-events.csv", "02-events-rows-left-out.csv",
                                 "03-events-incomplete.csv"]
        assert len(rows_of(files["01-events.csv"])) == 1 + 2
        assert rows_of(files["02-events-rows-left-out.csv"]) == [
            ["rows_kept", "rows_returned_at_least", "rows_left_out_at_least"], ["2", "8", "6"]]
        notice = rows_of(files["03-events-incomplete.csv"])
        assert notice[0] == ["incomplete", "reason"] and len(notice) == 2
        assert notice[1][0] == "partial_result" and SCAN_NOTE in notice[1][1]
    else:
        (text,) = files.values()
        found = json.loads(text)
        block = found["sections"][0]["blocks"][0]
        assert found["errors"] == 1 and found["incomplete"] == 1
        assert block["incomplete"]["code"] == "partial_result"
        assert block["meta"]["partial"] is True and block["meta"]["more"] is True
        assert block["meta"]["exact"] is False
        assert block["table"]["total_rows"] == 8 and block["table"]["at_least"] is True


def test_a_scheduled_run_with_a_partial_result_fails_once_and_sends_nothing():
    app, service, clock, wire = make(scan=2)
    record = service.create(mailed(app, [{"title": "Events", "query": "*"}],
                                   range={"start": "-1d", "end": "now"}))
    clock.now = NOW + 20 * 3600 + 30                  # the next day, 08:00:30
    (run,) = service.tick()
    assert run["trigger"] == "schedule" and run["status"] == "failed"
    assert run["complete"] is False and run["incomplete"][0]["code"] == "partial_result"
    assert "scan limit" in run["error"] and wire.requests == []
    assert "03-events-incomplete.csv" in kept_files(service, run)
    assert service.tick() == []                       # recorded once, not tried again
    assert service.state(service.get(record.id))["last_status"] == "failed"


def test_a_preview_says_that_the_result_is_incomplete():
    app, service, _, _ = make(scan=2)
    seen = service.preview(caller(app), report([{"title": "Events", "query": "*"}]))
    assert seen["errors"] == 1 and seen["complete"] is False
    assert seen["error"].startswith("Events: " + WORDS)
    assert [part["code"] for part in seen["incomplete"]] == ["partial_result"]
    assert [item["name"] for item in seen["files"]] == [
        "01-events.csv", "02-events-rows-left-out.csv", "03-events-incomplete.csv"]


CAUSES = {
    "no receipt": (stopped(["Some segments have no receipt and were omitted. A write may "
                            "still be in progress."], unacknowledged=True),
                   "unverified_publication", "no receipt and were omitted"),
    "a short page": (stopped(["the engine returned 2 of the 8 events it counted; the result "
                              "covers those only"], matched=8),
                     "partial_result", "returned 2 of the 8 events it counted"),
    "no progress": (stopped(["paging made no progress after 2 events; the result covers "
                             "those only"]),
                    "partial_result", "paging made no progress after 2 events"),
    "one timestamp": (stopped(["more than 2 events share one timestamp and the engine gives "
                               "no way to page through them; some of them are missing"]),
                      "partial_result", "some of them are missing"),
    "groups cut": (stopped(["A list of groups was cut at 2, the largest by count; the other "
                            "groups are missing."], table=True),
                   "partial_result", "A list of groups was cut at 2"),
    "no reason given": (stopped([]), "partial_result", "stopped before it had read every"),
}


@pytest.mark.parametrize("cause", sorted(CAUSES))
def test_every_cause_of_a_partial_result_fails_the_run_in_every_format(cause):
    answer, code, reason = CAUSES[cause]
    app, service, _, wire = make(answer=answer)
    record = service.create(mailed(app, [{"title": "Part", "query": "*"}]))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and wire.requests == [] and run["complete"] is False
    assert [part["code"] for part in run["incomplete"]] == [code]
    assert reason in run["error"] and reason in run["incomplete"][0]["message"]
    found = service.runner.document(caller(app), record.body, NOW)
    assert found["errors"] == 1 and found["incomplete"] == 1
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert "Incomplete: " + WORDS in page
    names = [item["name"] for item in render.render(found, "csv")]
    assert "part-incomplete.csv" in names[-1]
    block = json.loads(render.render(found, "json")[0]["data"].decode("utf-8"))[
        "sections"][0]["blocks"][0]
    assert block["incomplete"]["code"] == code and block["meta"]["partial"] is True
    assert summary.headline(found["sections"][0]).endswith(
        ", incomplete (the query did not read every matching event)")


@pytest.mark.parametrize("kind", ["table", "stat", "bar", "pie", "line"])
def test_a_partial_result_fails_the_run_whatever_is_drawn_from_it(kind):
    app, service, _, _ = make(answer=CAUSES["groups cut"][0])
    record = service.create(report([{"title": "Part", "kind": kind,
                                     "query": "* | stats count() by ecs.user.name"}],
                                   format="html"))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["incomplete"][0]["code"] == "partial_result"
    (page,) = kept_files(service, run).values()
    assert "Incomplete: " + WORDS in page and "A list of groups was cut at 2" in page


def test_a_number_that_counts_the_events_read_is_not_given_as_the_count():
    # A filter the engine cannot count on its own: two events were read, and more match.
    answer = Result(events=events(2), meta=dict(new_meta(), exact=False, more=True,
                                                matched=2, scanned=2))
    app, service, _, _ = make(answer=answer)
    record = service.create(report([{"title": "Sign-ins", "query": "*", "kind": "stat",
                                     "limit": 2}], format="html"))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["incomplete"][0]["code"] == "lower_bound"
    assert "more match" in run["error"]
    (page,) = kept_files(service, run).values()
    assert "Incomplete: This number counts the events that were read" in page


def test_a_number_the_engine_counted_is_whole_whatever_the_limit():
    app, service, _, _ = make()
    record = service.create(report([{"title": "Sign-ins", "query": "*", "kind": "stat",
                                     "limit": 2}], format="json"))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "succeeded" and run["incomplete"] == []
    block = json.loads(next(iter(kept_files(service, run).values())))["sections"][0][
        "blocks"][0]
    assert block["data"]["value"] == 8
    found = service.runner.document(caller(app), record.body, NOW)
    assert summary.headline(found["sections"][0]) == "Sign-ins: 8"


def test_one_partial_part_among_several_fails_the_run_and_names_it():
    app, service, _, wire = make(scan=2)
    sections = [{"title": "All", "query": "* | count", "kind": "stat"},
                {"title": "Latest", "query": "*"},
                {"title": "By user", "query": "* | stats count() by ecs.user.name"}]
    record = service.create(mailed(app, sections))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["errors"] == 1 and wire.requests == []
    assert [part["title"] for part in run["incomplete"]] == ["Latest"]
    assert run["error"].startswith("Latest: ") and "more)" not in run["error"]
    files = kept_files(service, run)
    assert sorted(files) == ["01-all.csv", "02-latest.csv", "03-latest-rows-left-out.csv",
                             "04-latest-incomplete.csv", "05-by-user.csv"]
    assert rows_of(files["01-all.csv"])[1] == ["8"]
    assert len(rows_of(files["05-by-user.csv"])) == 1 + 8
    # Two such parts: the run names the first and counts the other.
    record = service.create(report(sections + [{"title": "Again", "query": "*"}],
                                   name="Sign-in review, twice"))
    run = service.run_now(caller(app), record.id)
    assert run["errors"] == 2 and run["error"].endswith("(and 1 more)")
    assert [part["title"] for part in run["incomplete"]] == ["Latest", "Again"]


def test_a_part_that_fails_and_a_part_that_is_partial_are_both_counted():
    app, service, _, _ = make(scan=2)
    plain = app.query

    def query(request, text, **rest):
        if text.startswith("away"):
            raise RuntimeError("the engine is away")
        return plain(request, text, **rest)
    app.query = query
    record = service.create(report([{"title": "Broken", "query": "away | count"},
                                    {"title": "Latest", "query": "*"}], format="html"))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["errors"] == 2
    assert run["error"].startswith("Broken: ") and run["error"].endswith("(and 1 more)")
    (page,) = kept_files(service, run).values()
    assert "One part of this report could not be run." in page
    assert "One part of this report does not cover every matching event" in page


def test_a_partial_panel_of_a_dashboard_fails_the_run():
    app, service, _, wire = make(scan=2)
    app.services["dashboards"] = boards = dashboards(app)
    board = boards.create({"name": "Sign-ins", "panels": [
        {"title": "Total", "query": "* | count", "chart": "stat"},
        {"title": "Latest", "query": "*", "chart": "table"}]})
    record = service.create(mailed(app, [{"dashboard_id": board.id}], format="html"))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and wire.requests == []
    assert [(part["title"], part["code"]) for part in run["incomplete"]] == [
        ("Latest", "partial_result")]
    assert run["error"].startswith("Latest: " + WORDS) and "scan limit" in run["error"]
    (page,) = kept_files(service, run).values()
    assert "Incomplete: " + WORDS in page


def test_a_document_with_only_the_querys_word_for_it_is_held_to_the_same_rule():
    block = {"id": "sec_01", "title": "", "kind": "table", "query": "*", "status": "ok",
             "error": None, "meta": {"partial": True, "notes": []},
             "data": {"kind": "table", "columns": ["a"], "rows": [[1]], "total_rows": 1},
             "table": {"columns": ["a"], "rows": [[1]]}}
    sections = [{"id": "sec_01", "title": "Old", "source": "query", "status": "ok",
                 "error": None, "note": None, "blocks": [block]}]
    found = {"report": {"id": "rep_1", "name": "Old"}, "generated_at": "2026-12-21T12:00:00Z",
             "period": {"start": "2026-12-21T11:00:00Z", "end": "2026-12-21T12:00:00Z"},
             "ran_as": "ana", "sections": sections, "errors": 0, "skipped": 0}
    assert failures(sections) == 1 and first_failure(found)["where"] == "Old"
    assert first_failure(found)["code"] == "partial_result"
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert "Incomplete: " + WORDS in page
    assert "One part of this report does not cover every matching event" in page
    assert [item["name"] for item in render.render(found, "csv")] == [
        "01-old.csv", "02-old-incomplete.csv"]
    assert summary.headline(sections[0]).startswith("Old: 1 row, incomplete")


def test_a_partial_item_of_a_compliance_pack_is_an_incomplete_part():
    item = {"id": "sign-ins", "title": "Sign-ins by user", "type": "query", "status": "collected",
            "note": "", "columns": ["user"], "rows": [["ana"]], "truncated": False,
            "meta": {"partial": True, "approximate": False}}
    whole = dict(item, id="admins", title="Admins", meta={"partial": False})
    section = {"id": "sec_01", "title": "Access control", "source": "pack", "status": "ok",
               "error": None, "note": None, "blocks": [],
               "evidence": {"controls": [{"id": "AC-1", "items": [whole, item]}]}}
    assert failures([section]) == 1
    from trailgrep.reports.runner import unfinished
    assert unfinished([section]) == [{
        "id": "sec_01.AC-1.sign-ins", "title": "Access control, AC-1, Sign-ins by user",
        "code": "partial_result", "message": unfinished([section])[0]["message"]}]
    found = first_failure({"sections": [section]})
    assert found["where"] == "Access control, AC-1, Sign-ins by user"
    assert WORDS in found["message"]
    assert failures([dict(section, evidence={"controls": [{"id": "AC-1",
                                                           "items": [whole]}]})]) == 0


# -- the section kept its limit of rows --------------------------------------------------------

def test_two_of_eight_events_under_the_row_limit_is_sent_and_says_so_everywhere():
    app, service, _, wire = make()
    record = service.create(mailed(app, [{"title": "Events", "query": "*", "limit": 2}]))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "delivered" and run["errors"] == 0 and run["incomplete"] == []
    cut = [{"id": "sec_01", "title": "Events", "kept": 2, "of": 8, "at_least": False,
            "limit": 2}]
    assert run["cut"] == cut and run["complete"] is False
    assert service.run(record.id, run["id"])["cut"] == cut        # the kept record
    message = email.message_from_bytes(wire.requests[0].body, policy=policy.default)
    text = message.get_body(("plain",)).get_content()
    assert "Not every row is in this report." in text and "- Events: 2 of 8 rows" in text
    sent = {part.get_filename(): part.get_content() for part in message.iter_attachments()}
    assert sorted(sent) == ["01-events.csv", "02-events-rows-left-out.csv"]
    files = kept_files(service, run)
    assert len(rows_of(files["01-events.csv"])) == 1 + 2
    assert rows_of(files["02-events-rows-left-out.csv"]) == [
        ["rows_kept", "rows_returned", "rows_left_out"], ["2", "8", "6"]]
    found = service.runner.document(caller(app), record.body, NOW)
    assert found["cut"] == 1 and found["incomplete"] == 0 and found["errors"] == 0
    page = render.render(found, "html")[0]["data"].decode("utf-8")
    assert "Showing 2 of 8 rows." in page and "Incomplete" not in page
    block = json.loads(render.render(found, "json")[0]["data"].decode("utf-8"))[
        "sections"][0]["blocks"][0]
    assert block["cut"] == {"kept": 2, "of": 8, "at_least": False, "limit": 2,
                            "figure": False}
    assert block["table"]["total_rows"] == 8 and block["table"]["truncated"] is True
    assert block["data"]["total_rows"] == 8 and block["data"]["truncated"] is True
    assert block["meta"]["more"] is True and block["meta"]["matched"] == 8
    assert summary.headline(found["sections"][0]) == "Events: 2 of 8 rows"


def test_the_api_answer_for_a_run_says_what_it_does_not_hold():
    app, service, _, _ = make()
    router = Router()
    routes.register(router)
    record = service.create(report([{"title": "Events", "query": "*", "limit": 2}]))
    ran = call(app, router, "POST", "/v1/reports/%s/run" % record.id)
    assert ran.status == 200
    run = ran.json_body()
    assert run["status"] == "succeeded" and run["complete"] is False
    assert [(part["title"], part["kept"], part["of"]) for part in run["cut"]] == [
        ("Events", 2, 8)]
    (listed,) = call(app, router, "GET", "/v1/reports/%s/runs" % record.id).json_body()[
        "items"]
    one = call(app, router, "GET",
               "/v1/reports/%s/runs/%s" % (record.id, run["id"])).json_body()
    for answer in (listed, one):
        assert answer["cut"] == run["cut"] and answer["incomplete"] == []
        assert answer["complete"] is False


def test_a_scheduled_run_that_is_cut_is_sent_and_says_so():
    app, service, clock, wire = make()
    service.create(mailed(app, [{"title": "Events", "query": "*", "limit": 2}],
                          range={"start": "-1d", "end": "now"}))
    clock.now = NOW + 20 * 3600 + 30
    (run,) = service.tick()
    assert run["status"] == "delivered" and run["complete"] is False
    assert [(part["kept"], part["of"]) for part in run["cut"]] == [(2, 8)]
    text = email.message_from_bytes(wire.requests[0].body, policy=policy.default).get_body(
        ("plain",)).get_content()
    assert "- Events: 2 of 8 rows" in text


@pytest.mark.parametrize("limit, cut", [(8, []), (9, []), (7, [(7, 8)]), (1, [(1, 8)])])
def test_exactly_the_limit_is_whole_and_one_row_more_is_cut(limit, cut):
    app, service, _, _ = make()
    record = service.create(report([{"title": "Events", "query": "*", "limit": limit}]))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "succeeded"
    assert [(part["kept"], part["of"]) for part in run["cut"]] == cut
    assert run["complete"] is (not cut)
    assert sorted(kept_files(service, run)) == ["01-events.csv"] + (
        ["02-events-rows-left-out.csv"] if cut else [])


def test_no_rows_at_all_is_a_complete_run():
    app, service, _, wire = make()
    record = service.create(mailed(app, [{"title": "Events", "query": "nomatch", "limit": 2},
                                         {"title": "By user", "limit": 2,
                                          "query": "nomatch | stats count() by ecs.user.name"}]))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "delivered" and run["complete"] is True
    assert run["cut"] == [] and run["incomplete"] == [] and run["errors"] == 0
    assert sorted(kept_files(service, run)) == ["01-events.csv", "02-by-user.csv"]
    text = email.message_from_bytes(wire.requests[0].body, policy=policy.default).get_body(
        ("plain",)).get_content()
    assert "Not every row" not in text and "incomplete" not in text


def test_a_run_that_could_not_start_is_not_complete():
    app, service, clock, _ = make()
    record = service.create(report([{"title": "Events", "query": "*"}]))
    app.store.mutate("reports", record.id,
                     lambda body: body.update(owner="gone", owner_id=None))
    clock.now = NOW + 20 * 3600 + 30
    (run,) = service.tick()
    assert run["status"] == "failed" and run["complete"] is False
    assert run["cut"] == [] and run["incomplete"] == []


def test_a_panel_that_lists_fewer_events_than_match_says_so():
    app, service, _, _ = make(count=2100)
    app.services["dashboards"] = boards = dashboards(app)
    board = boards.create({"name": "Sign-ins", "panels": [
        {"title": "Latest", "query": "*", "chart": "table"}]})
    record = service.create(report([{"dashboard_id": board.id}], format="json"))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "succeeded" and run["complete"] is False
    (part,) = run["cut"]
    assert part["title"] == "Latest" and part["of"] == 2100 and part["kept"] < 2100
    assert part["at_least"] is False
    found = service.runner.document(caller(app), record.body, NOW)
    assert summary.headline(found["sections"][0]) == \
        "Sign-ins: 1 panel, %s of 2,100 rows" % format(part["kept"], ",")
