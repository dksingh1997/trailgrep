"""A run that holds less than its report asks for says so wherever its status is read.

A run whose parts kept their limit of rows, or left a part out, is still `succeeded` or
`delivered`: the limit and the sharing rule did what they are for. Its record has
`complete: false` and says what is missing. Everything that shows or passes on the
status of a run has to carry that with it, so that nothing reads "delivered" as "all of
it": the list of reports, the report itself, the answers of the API, the download, the
audit entry, the email and the summary a chat, a pager or a webhook gets.
"""

import email
import json
from email import policy

import pytest

from trailgrep.api.router import Router
from trailgrep.api.routes import reports as routes
from trailgrep.api.testing import call
from trailgrep.dashboards.service import create as dashboards
from trailgrep.reports import summary
from test_reports_incomplete import make, report
from test_reports_service import DAY, NOW, caller, mail_sink, person
from test_reports_sink_delivery import SLACK_URL, sink, texts

CUT = {"title": "Events", "query": "*", "limit": 2}
WHOLE = {"title": "All", "query": "* | count", "kind": "stat"}
PARTIAL = {"title": "Events", "query": "*"}           # with `make(scan=2)`: 2 of 8 are read
DAY_BEFORE = {"start": "-1d", "end": "now"}
PANELS = [{"title": "Secret panel", "query": "* | count", "chart": "stat"}]
ROWS = "Not every row is in this report: 1 part keeps the rows up to its limit."
PARTS = "Not every part is in this report: 1 part was left out of this run."


def site(sections, mail=None, **changes):
    app, service, clock, wire = make()
    mail_sink(app, **(mail or {}))
    changes.setdefault("delivery", {"type": "email", "sink": "mail"})
    record = service.create(report(sections, **changes))
    router = Router()
    routes.register(router)
    return app, service, clock, wire, record, router


def left_out_site(sections, **changes):
    """A report of bob's that holds a dashboard of ana's, which she then stops sharing:
    the scheduled run leaves that section out."""
    app, service, clock, wire = make()
    mail_sink(app)
    app.services["dashboards"] = boards = dashboards(app)
    ana, bob = person(app, "ana", "analyst"), person(app, "bob", "analyst")
    board = boards.create({"name": "Secret board", "panels": PANELS, "visibility": "workspace"},
                          actor=ana)
    changes.setdefault("delivery", {"type": "email", "sink": "mail"})
    record = service.create(report(sections + [{"dashboard_id": board.id}],
                                   range=dict(DAY_BEFORE), **changes), actor=bob)
    boards.update(board.id, {"visibility": "private"}, actor=ana, partial=True, viewer=ana)
    clock.now = NOW + DAY
    (run,) = service.tick()
    router = Router()
    routes.register(router)
    return app, service, wire, record, run, router


def mail(wire):
    (sent,) = wire.requests
    message = email.message_from_bytes(sent.body, policy=policy.default)
    return message["Subject"], message.get_body(("plain",)).get_content()


# -- the list of reports and the report itself ---------------------------------------------------

def test_the_list_and_the_report_say_that_the_last_run_was_cut():
    app, service, _, _, record, router = site([CUT, WHOLE])
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "delivered" and run["complete"] is False and len(run["cut"]) == 1
    for seen in (service.brief(record), service.view(record),
                 call(app, router, "GET", "/v1/reports").json_body()["items"][0],
                 call(app, router, "GET", "/v1/reports/%s" % record.id).json_body()):
        assert seen["last_status"] == "delivered" and seen["last_run_id"] == run["id"]
        assert seen["last_complete"] is False
        assert (seen["last_cut"], seen["last_incomplete"], seen["last_skipped"]) == (1, 0, 0)


def test_a_whole_run_reads_as_complete_and_a_report_that_never_ran_as_not_known():
    app, service, _, _, record, _ = site([WHOLE])
    seen = service.brief(record)
    assert seen["last_status"] is None and seen["last_complete"] is None
    assert (seen["last_cut"], seen["last_incomplete"], seen["last_skipped"]) == (None,) * 3
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "delivered" and run["complete"] is True
    seen = service.view(record)
    assert seen["last_complete"] is True
    assert (seen["last_cut"], seen["last_incomplete"], seen["last_skipped"]) == (0, 0, 0)


def test_the_list_says_a_part_was_left_out_and_an_incomplete_run_is_counted():
    app, service, _, record, run, _ = left_out_site([WHOLE])
    assert run["status"] == "delivered" and len(run["skipped"]) == 1
    seen = service.brief(record)
    assert seen["last_complete"] is False
    assert (seen["last_cut"], seen["last_incomplete"], seen["last_skipped"]) == (0, 0, 1)
    app, service, _, _ = make(scan=2)
    record = service.create(report([PARTIAL]))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and len(run["incomplete"]) == 1
    seen = service.brief(record)
    assert seen["last_status"] == "failed" and seen["last_complete"] is False
    # Two of the eight events were read: the part is incomplete, and it keeps fewer rows
    # than match, so the run lists it under both.
    assert (seen["last_cut"], seen["last_incomplete"], seen["last_skipped"]) == (1, 1, 0)


def test_what_was_read_about_the_last_run_can_be_sent_back_with_the_report():
    app, service, _, _, record, router = site([CUT])
    service.run_now(caller(app), record.id)
    read = call(app, router, "GET", "/v1/reports/%s" % record.id).json_body()
    assert read["last_complete"] is False and read["last_cut"] == 1
    sent = call(app, router, "PUT", "/v1/reports/%s" % record.id, dict(read, name="Renamed"))
    assert sent.status == 200, sent.json_body()
    assert sent.json_body()["name"] == "Renamed" and sent.json_body()["last_cut"] == 1


def test_a_run_recorded_before_runs_said_this_reads_as_not_known():
    app, service, _, _, record, router = site([WHOLE])
    old = {"id": "rrun_old", "report_id": record.id, "report_name": "Sign-in review",
           "trigger": "manual", "scheduled_for": None, "started_at": "2026-12-20T08:00:00Z",
           "finished_at": "2026-12-20T08:00:01Z", "status": "delivered", "error": None,
           "ran_as": "system", "period": None, "range": None, "format": "csv", "errors": 0,
           "files": [], "bytes": 0, "delivery": None, "scope": None}
    service.log.add(old, [{"name": "01-all.csv", "content_type": "text/csv",
                           "data": b"count\r\n8\r\n"}])
    seen = service.brief(record)
    assert seen["last_status"] == "delivered" and seen["last_complete"] is None
    assert (seen["last_cut"], seen["last_incomplete"], seen["last_skipped"]) == (None,) * 3
    one = call(app, router, "GET", "/v1/reports/%s/runs/rrun_old" % record.id).json_body()
    assert one["complete"] is None and one["cut"] == [] and one["incomplete"] == []
    assert one["skipped"] == []
    got = call(app, router, "GET", "/v1/reports/%s/runs/rrun_old/download" % record.id)
    assert dict(got.headers)["X-Trailgrep-Complete"] == "unknown"


# -- the answers of the API ------------------------------------------------------------------------

def test_a_run_answers_with_what_it_does_not_hold_and_so_does_the_list_of_runs():
    app, service, _, _, record, router = site([CUT, WHOLE])
    ran = call(app, router, "POST", "/v1/reports/%s/run" % record.id).json_body()
    listed = call(app, router, "GET", "/v1/reports/%s/runs" % record.id).json_body()
    one = call(app, router, "GET", "/v1/reports/%s/runs/%s" % (record.id, ran["id"]))
    for seen in (ran, listed["items"][0], one.json_body()):
        assert seen["status"] == "delivered" and seen["complete"] is False
        assert seen["cut"] == [{"id": "sec_01", "title": "Events", "kept": 2, "of": 8,
                                "at_least": False, "limit": 2}]
        assert seen["incomplete"] == [] and seen["skipped"] == [] and seen["errors"] == 0


def test_a_preview_answers_with_the_same_lists_as_a_run():
    app, service, _, _, record, router = site([CUT, WHOLE])
    seen = call(app, router, "POST", "/v1/reports/preview", report([CUT, WHOLE])).json_body()
    assert seen["complete"] is False and seen["errors"] == 0 and seen["error"] is None
    assert seen["cut"] == [{"id": "sec_01", "title": "Events", "kept": 2, "of": 8,
                            "at_least": False, "limit": 2}]
    assert seen["incomplete"] == [] and seen["skipped"] == []


@pytest.mark.parametrize("sections, status, complete, partial", [
    ([CUT, WHOLE], "delivered", "false", None),
    ([WHOLE], "delivered", "true", None),
])
def test_the_download_says_what_kind_of_run_the_file_is_of(sections, status, complete,
                                                           partial):
    app, service, _, _, record, router = site(sections)
    run = service.run_now(caller(app), record.id)
    got = call(app, router, "GET", "/v1/reports/%s/runs/%s/download" % (record.id, run["id"]))
    headers = dict(got.headers)
    assert got.status == 200 and headers["X-Trailgrep-Run-Status"] == status
    assert headers["X-Trailgrep-Complete"] == complete
    assert headers.get("X-Trailgrep-Partial") == partial
    one = call(app, router, "GET", "/v1/reports/%s/runs/%s/download?file=%s"
               % (record.id, run["id"], run["files"][0]["name"]))
    assert dict(one.headers)["X-Trailgrep-Complete"] == complete


def test_the_download_of_a_failed_run_says_failed_and_partial():
    app, service, _, _ = make(scan=2)
    record = service.create(report([PARTIAL]))
    router = Router()
    routes.register(router)
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["files"]
    got = call(app, router, "GET", "/v1/reports/%s/runs/%s/download" % (record.id, run["id"]))
    headers = dict(got.headers)
    assert headers["X-Trailgrep-Run-Status"] == "failed"
    assert headers["X-Trailgrep-Complete"] == "false" and headers["X-Trailgrep-Partial"] == "true"


# -- the audit entry -------------------------------------------------------------------------------

def test_the_audit_entry_of_a_run_says_whether_it_is_complete_and_what_is_missing():
    app, service, _, _, record, _ = site([CUT, WHOLE])
    run = service.run_now(caller(app), record.id)
    entry = app.audit_log[-1]
    assert entry["action"] == "report.run" and entry["outcome"] == "success"
    assert entry["detail"] == {
        "run_id": run["id"], "trigger": "manual", "status": "delivered", "ran_as": "system",
        "scheduled_for": None, "error": None, "complete": False, "errors": 0,
        "incomplete": 0, "cut": 1, "skipped": 0}
    whole = service.create(report([WHOLE], name="Whole"))
    service.run_now(caller(app), whole.id)
    detail = app.audit_log[-1]["detail"]
    assert detail["complete"] is True
    assert (detail["errors"], detail["incomplete"], detail["cut"], detail["skipped"]) == (0,) * 4


def test_the_audit_entry_of_a_run_that_left_a_part_out_or_is_incomplete_says_so():
    app, _, _, _, run, _ = left_out_site([WHOLE])
    detail = [entry for entry in app.audit_log if entry["action"] == "report.run"][-1]["detail"]
    assert detail["status"] == "delivered" and detail["complete"] is False
    assert (detail["cut"], detail["skipped"]) == (0, 1)
    app, service, _, _ = make(scan=2)
    record = service.create(report([PARTIAL]))
    service.run_now(caller(app), record.id)
    entry = app.audit_log[-1]
    assert entry["outcome"] == "failure" and entry["detail"]["complete"] is False
    assert (entry["detail"]["errors"], entry["detail"]["incomplete"]) == (1, 1)


# -- the email -------------------------------------------------------------------------------------

def test_the_subject_of_the_email_says_that_rows_were_left_out():
    app, service, _, wire, record, _ = site([CUT, WHOLE])
    service.run_now(caller(app), record.id)
    subject, text = mail(wire)
    assert subject == "[Trailgrep] Sign-in review (2026-12-21), rows left out"
    assert "Not every row is in this report." in text and "- Events: 2 of 8 rows" in text
    assert "left out of this run" not in text


def test_the_subject_of_a_whole_run_says_nothing_of_the_kind():
    app, service, _, wire, record, _ = site([WHOLE])
    service.run_now(caller(app), record.id)
    subject, text = mail(wire)
    assert subject == "[Trailgrep] Sign-in review (2026-12-21)"
    assert "Not every" not in text


def test_the_email_names_a_part_that_was_left_out():
    _, _, wire, _, run, _ = left_out_site([WHOLE])
    subject, text = mail(wire)
    assert subject == "[Trailgrep] Sign-in review (2026-12-22), parts left out"
    assert "Not every part is in this report. These parts were left out of this run:" in text
    assert "- Dashboard: This dashboard is not visible to the report's owner (bob)" in text
    assert "Secret" not in text


def test_rows_and_a_part_left_out_are_both_in_the_subject_and_the_text():
    _, _, wire, _, run, _ = left_out_site([CUT])
    assert run["status"] == "delivered" and run["cut"] and run["skipped"]
    subject, text = mail(wire)
    assert subject == "[Trailgrep] Sign-in review (2026-12-22), rows and parts left out"
    assert "- Events: 2 of 8 rows" in text and "- Dashboard: This dashboard is not" in text


def test_a_long_subject_is_shortened_before_the_words_that_say_it():
    app, service, _, wire, record, _ = site(
        [CUT], mail={"subject_prefix": "[Trailgrep, the weekly review of the security team]"},
        delivery={"type": "email", "sink": "mail", "subject": "Sign-ins " * 22})
    service.run_now(caller(app), record.id)
    subject, _ = mail(wire)
    assert len(subject) == 250 and subject.endswith(", rows left out")
    assert subject.startswith("[Trailgrep, the weekly review of the security team] Sign-ins ")


# -- the summary a chat, a pager or a webhook gets -------------------------------------------------

def with_summary_sinks(app):
    app.config["public_url"] = "https://trailgrep.example.com/"
    sink(app, "secops-slack", "slack", webhook_url=SLACK_URL)
    sink(app, "soc-hook", "webhook", url="https://hooks.example.com/reports")
    sink(app, "team", "teams", webhook_url="https://example.webhook.office.com/webhookb2/abc")
    sink(app, "pager", "pagerduty", routing_key="x" * 32)


@pytest.mark.parametrize("name", ["secops-slack", "soc-hook", "team", "pager"])
def test_every_sink_that_gets_a_summary_is_told_that_rows_were_left_out(name):
    app, service, _, wire = make()
    with_summary_sinks(app)
    record = service.create(report([CUT, WHOLE], delivery={"type": "sink", "sink_id": name}))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "delivered", run["error"]
    (sent,) = wire.requests
    said = "\n".join(texts(json.loads(sent.body)))
    assert ROWS in said and "Events: 2 of 8 rows" in said
    # As a fact of its own beside the period and the run, under the label `Not complete`.
    assert "1 part keeps the rows up to its limit" in said.replace(ROWS, "")
    assert "Not complete" in sent.body.decode("utf-8")


def test_a_webhook_carries_the_cut_as_data():
    app, service, _, wire = make()
    with_summary_sinks(app)
    record = service.create(report([CUT, WHOLE],
                                   delivery={"type": "sink", "sink_id": "soc-hook"}))
    run = service.run_now(caller(app), record.id)
    payload = json.loads(wire.requests[0].body)
    assert payload["kind"] == "report" and payload["trailgrep"]["event"] == "report.ready"
    assert payload["run"] == {"id": run["id"], "report_id": record.id, "complete": False,
                              "cut": run["cut"], "skipped": []}
    assert payload["run"]["cut"][0]["kept"] == 2 and payload["run"]["cut"][0]["of"] == 8
    assert {"label": "Not complete",
            "value": "1 part keeps the rows up to its limit"} in payload["fields"]
    assert payload["message"].split("\n")[2] == ROWS


def test_a_summary_of_a_whole_run_says_it_is_complete_and_nothing_else():
    app, service, _, wire = make()
    with_summary_sinks(app)
    record = service.create(report([WHOLE], delivery={"type": "sink", "sink_id": "soc-hook"}))
    run = service.run_now(caller(app), record.id)
    payload = json.loads(wire.requests[0].body)
    assert payload["run"] == {"id": run["id"], "report_id": record.id, "complete": True,
                              "cut": [], "skipped": []}
    assert [item["label"] for item in payload["fields"]] == ["Period", "Run as", "Run"]
    assert "Not every" not in payload["message"]


def test_a_summary_says_that_a_part_was_left_out():
    _, _, wire, record, run, _ = left_out_site(
        [WHOLE], delivery=None)                       # kept only: the summary is built here
    document = {"sections": [{"id": "sec_01", "title": "All", "status": "ok", "blocks": []}]}
    text = summary.message({"name": "Sign-in review"}, run, document, [],
                           {"download": None, "path": "/v1/x"})
    assert PARTS in text and ROWS not in text


def test_the_words_stay_when_the_list_of_sections_is_shortened():
    sections = [{"title": "Section %02d %s" % (n, "of the weekly review " * 5),
                 "query": "* | count", "kind": "stat"} for n in range(29)] + [CUT]
    app, service, _, wire = make()
    with_summary_sinks(app)
    record = service.create(report(sections, delivery={"type": "sink", "sink_id": "soc-hook"}))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "delivered" and len(run["cut"]) == 1
    message = json.loads(wire.requests[0].body)["message"]
    assert "more section" in message and "Events: 2 of 8 rows" not in message
    assert ROWS in message and len(message) <= summary.MAX_MESSAGE_CHARS
