"""Delivery of a report through any sink, and a run that names its own period.

Every message goes to the recording transport; nothing leaves the machine.
"""

import email
import json
from email import policy

import pytest

from trailgrep.reports import summary
from trailgrep.store import ValidationError
from test_reports_service import DAY, NOW, Wire, caller, mail_sink, make, report

SLACK_URL = "https://hooks.slack.com/services/T0000/B0000/s3cr3t-slack-path"


def sink(app, name, kind, **config):
    return app.store.create("sinks", {"name": name, "type": kind, "config": config})


def with_sinks(public_url="https://trailgrep.example.com/"):
    app, service, clock, wire = make()
    if public_url:
        app.config["public_url"] = public_url
    sink(app, "secops-slack", "slack", webhook_url=SLACK_URL)
    sink(app, "soc-hook", "webhook", url="https://hooks.example.com/reports")
    sink(app, "team", "teams",
         webhook_url="https://example.webhook.office.com/webhookb2/abc")
    return app, service, clock, wire


def texts(value):
    """Every string inside a JSON value."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for item in value.values() for text in texts(item)]
    if isinstance(value, list):
        return [text for item in value for text in texts(item)]
    return []


# -- saving -------------------------------------------------------------------------------

def test_a_report_can_name_any_sink_and_reads_back_the_way_it_was_sent():
    app, service, _, _ = with_sinks()
    record = service.create(report(delivery={"type": "sink", "sink_id": "secops-slack"}))
    assert service.view(record)["delivery"] == {"type": "sink", "sink_id": "secops-slack"}
    assert service.brief(record)["delivery"] == {"type": "sink", "sink_id": "secops-slack"}
    # a change of something else keeps it; a new delivery replaces it; null removes it
    kept = service.update(record.id, {"enabled": False}, partial=True)
    assert service.view(kept)["delivery"] == {"type": "sink", "sink_id": "secops-slack"}
    mail_sink(app)
    mailed = service.update(record.id, {"delivery": {"type": "email", "sink": "mail"}},
                            partial=True)
    assert service.view(mailed)["delivery"] == {"type": "email", "sink": "mail"}
    back = service.update(record.id, {"delivery": {"type": "sink", "sink_id": "team"}},
                          partial=True)
    assert service.view(back)["delivery"] == {"type": "sink", "sink_id": "team"}
    none = service.update(record.id, {"delivery": None}, partial=True)
    assert service.view(none)["delivery"] is None


@pytest.mark.parametrize("delivery, field, words", [
    ({"type": "sink"}, "delivery.sink_id", "delivery.sink_id is required"),
    ({"type": "sink", "sink_id": "nowhere"}, "delivery.sink_id",
     "There is no sink with the id or name nowhere"),
    ({"type": "sink", "sink_id": "team", "subject": "x"}, "delivery.subject",
     "unknown key for sink: subject. It takes: type, sink_id"),
    ({"type": "pager", "sink_id": "team"}, "delivery.type",
     "delivery.type must be email, objstore or sink"),
])
def test_a_sink_delivery_that_cannot_work_is_refused_on_save(delivery, field, words):
    app, service, _, _ = with_sinks()
    with pytest.raises(ValidationError) as caught:
        service.create(report(delivery=delivery))
    assert caught.value.field == field and words in str(caught.value)


# -- what is sent -------------------------------------------------------------------------

def test_a_chat_sink_gets_the_title_period_headline_numbers_and_a_link():
    app, service, clock, wire = with_sinks()
    record = service.create(report(description="Daily numbers",
                                   delivery={"type": "sink", "sink_id": "secops-slack"}))
    clock.now = NOW + DAY
    run = service.tick()[0]
    assert run["status"] == "delivered", run["error"]
    download = "https://trailgrep.example.com/v1/reports/%s/runs/%s/download" % (record.id,
                                                                              run["id"])
    assert run["delivery"] == {
        "type": "sink", "sink": "secops-slack", "sink_type": "slack", "output": "linked",
        "status": "delivered", "sent": 1,
        "detail": "Sent a summary to the slack sink secops-slack. It links to the download."}
    assert len(wire.requests) == 1                      # one message, one attempt
    sent = wire.requests[0]
    assert (sent.method, sent.kind, sent.url) == ("POST", "http", SLACK_URL)
    payload = json.loads(sent.body)
    said = "\n".join(texts(payload))
    assert "Report: Sign-in review" in said
    assert "Period: 2026-12-21T08:00:00Z to 2026-12-22T08:00:00Z (UTC)" in said
    assert "Run as: system" in said and "Daily numbers" in said
    assert "Events: 30" in said and "By action: 2 rows" in said
    assert "File: sign-in-review-20261222-0800.html" in said
    assert "Download (sign in first): %s" % download in said
    # the page link is named for what it opens: a report is not called an alert
    assert "View report" in said and "Download the output" in said
    assert "View alert" not in said
    links = [item for item in texts(payload) if item.startswith("https://")]
    assert sorted(links) == sorted([
        "https://trailgrep.example.com/dashboards/reports/%s" % record.id, download])
    # the file itself did not travel, and stays on the server
    assert b"<!DOCTYPE html>" not in sent.body
    assert service.download(record.id, run["id"])[2].startswith(b"<!DOCTYPE html>")


def test_without_a_public_url_the_summary_says_where_to_download():
    app, service, clock, wire = with_sinks(public_url=None)
    record = service.create(report(delivery={"type": "sink", "sink_id": "soc-hook"}))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "delivered" and run["delivery"]["output"] == "kept"
    assert "says where to download" in run["delivery"]["detail"]
    payload = json.loads(wire.requests[0].body)
    # a receiver is told it is a report, not an alert: no rule, no severity
    assert payload["kind"] == "report" and payload["name"] == "Sign-in review"
    assert payload["id"] == "report_%s" % run["id"]
    assert payload["trailgrep"]["event"] == "report.ready"
    assert wire.requests[0].headers["X-Trailgrep-Event"] == "report.ready"
    assert "rule_id" not in payload and "severity" not in payload
    assert payload["period"] == {"start": "2026-12-20T12:00:00Z",
                                 "end": "2026-12-21T12:00:00Z"}
    assert payload["title"] == "Report: Sign-in review"
    message = payload["message"]
    assert payload["trailgrep"]["text"] == message
    assert ("Download it in Trailgrep under Dashboards, Reports, Sign-in review, run %s, or "
            "from the API at /v1/reports/%s/runs/%s/download."
            % (run["id"], record.id, run["id"])) in message
    assert "url" not in payload and not [item for item in texts(payload)
                                         if item.startswith("http")]


def test_a_webhook_and_teams_get_the_same_summary_in_their_own_shape():
    app, service, _, wire = with_sinks()
    for name, host in (("soc-hook", "hooks.example.com"),
                       ("team", "example.webhook.office.com")):
        del wire.requests[:]
        record = service.create(report(name="Review for " + name,
                                       delivery={"type": "sink", "sink_id": name}))
        run = service.run_now(caller(app), record.id)
        assert run["status"] == "delivered" and run["delivery"]["output"] == "linked"
        assert len(wire.requests) == 1 and host in wire.requests[0].url
        said = "\n".join(texts(json.loads(wire.requests[0].body)))
        assert "Report: Review for " + name in said and "Events: 30" in said
        assert "https://trailgrep.example.com/dashboards/reports/%s" % record.id in said


def test_an_email_or_object_storage_sink_named_this_way_still_carries_the_files():
    app, service, _, wire = with_sinks()
    mail_sink(app)
    sink(app, "archive", "objstore", url="s3://example-archive/trailgrep")
    mailed = service.create(report(format="csv", delivery={"type": "sink", "sink_id": "mail"}))
    run = service.run_now(caller(app), mailed.id)
    assert run["status"] == "delivered" and run["delivery"]["output"] == "attached"
    message = email.message_from_bytes(wire.requests[0].body, policy=policy.default)
    assert sorted(part.get_filename() for part in message.iter_attachments()) == [
        "01-events.csv", "02-by-action.csv"]
    del wire.requests[:]
    stored = service.create(report(name="Kept", format="csv",
                                   delivery={"type": "sink", "sink_id": "archive"}))
    run = service.run_now(caller(app), stored.id)
    assert run["status"] == "delivered" and run["delivery"]["output"] == "stored"
    assert [item.kind for item in wire.requests] == ["objstore", "objstore"]
    assert wire.requests[0].meta["key"].startswith("reports/kept/")


def test_markup_in_a_name_or_a_value_reaches_a_chat_sink_as_text():
    app, service, _, wire = with_sinks()
    app.engine.add("main", [{"_time": "2026-12-21T11:40:00.000Z", "_type": "okta:system",
                             "ecs": {"event": {"action": "<!channel> <script>x</script>"}}}])
    record = service.create(report(
        name="<!here> *bold* <https://evil.example.com|click>",
        sections=[{"title": "<@U123> & co", "query": "* | count", "kind": "stat"}],
        delivery={"type": "sink", "sink_id": "secops-slack"}))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "delivered"
    body = wire.requests[0].body.decode("utf-8")
    for raw in ("<!here>", "<@U123>", "<https://evil.example.com|click>"):
        assert raw not in body
    assert "&lt;!here&gt;" in body and "&lt;@U123&gt; &amp; co" in body


# -- failures -----------------------------------------------------------------------------

def test_a_sink_that_refuses_the_summary_fails_the_run_once_with_secrets_masked():
    app, service, clock, _ = with_sinks()
    service.transport = wire = Wire(status=500)
    record = service.create(report(delivery={"type": "sink", "sink_id": "secops-slack"}))
    clock.now = NOW + DAY
    run = service.tick()[0]
    assert run["status"] == "failed" and run["delivery"]["status"] == "failed"
    assert "The sink secops-slack did not accept the summary" in run["error"]
    assert "s3cr3t-slack-path" not in repr(run)
    assert len(wire.requests) == 1 and service.tick() == []      # no retry, no repeat
    assert service.download(record.id, run["id"])[2].startswith(b"<!DOCTYPE html>")
    quiet = service.run_now(caller(app), record.id, send=False)
    assert quiet["status"] == "succeeded" and quiet["delivery"] is None
    assert len(wire.requests) == 1


def test_a_removed_or_disabled_sink_fails_the_delivery_and_says_which():
    app, service, _, wire = with_sinks()
    record = service.create(report(delivery={"type": "sink", "sink_id": "team"}))
    found = app.store.get_by_unique("sinks", "team")
    app.store.mutate("sinks", found.id, lambda body: body.update({"enabled": False}))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["error"] == "The sink team is disabled."
    app.store.delete("sinks", found.id)
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["error"] == "The sink team no longer exists."
    assert wire.requests == []


# -- the summary text ---------------------------------------------------------------------

def test_headlines_for_every_kind_of_section():
    ok = {"status": "ok", "error": None}
    stat = dict(ok, title="Sign-ins", source="query", blocks=[
        {"status": "ok", "kind": "stat", "data": {"value": 12345, "label": "count"},
         "table": {"columns": ["count"], "rows": [[12345]]}}])
    table = dict(ok, title="By user", source="query", blocks=[
        {"status": "ok", "kind": "table", "table": {"columns": ["u"], "rows": [[1], [2], [3]]}}])
    empty = dict(ok, title="Root use", source="query", blocks=[
        {"status": "ok", "kind": "table", "table": {"columns": ["u"], "rows": []}}])
    board = dict(ok, title="AWS", source="dashboard", blocks=[
        {"status": "ok", "kind": "bar", "table": {"columns": ["a"], "rows": [[1]]}},
        {"status": "ok", "kind": "line", "table": {"columns": ["a"], "rows": [[1], [2]]}}])
    pack = dict(ok, title="SOC 2", source="pack", blocks=[], evidence={"summary": {
        "controls": 4, "items": 9, "collected": 5, "empty": 3, "not_collected": 1,
        "error": 0}})
    broken = {"status": "error", "title": "Gone", "error": {"message": "No such dashboard."}}
    assert [summary.headline(item) for item in (stat, table, empty, board, pack, broken)] == [
        "Sign-ins: 12,345", "By user: 3 rows", "Root use: no rows", "AWS: 2 panels, 3 rows",
        "SOC 2: 9 evidence items, 5 with evidence, 3 with no data, 1 not collected",
        "Gone: failed (No such dashboard.)"]
    assert [summary.number(value) for value in (0, 1234567, 2.0, 0.256, None, "text")] == [
        "0", "1,234,567", "2", "0.26", "no value", "text"]


def test_a_long_report_is_cut_to_fit_a_chat_message():
    sections = [{"status": "ok", "title": "Section %02d %s" % (number, "x" * 100),
                 "source": "query", "blocks": []} for number in range(30)]
    run = {"id": "rrun_1", "report_id": "rep_1",
           "period": {"start": "2026-12-01T00:00:00Z", "end": "2026-12-02T00:00:00Z"}}
    text = summary.message({"name": "Big"}, run, {"sections": sections},
                           [{"name": "big.html", "data": b"x" * 2048}],
                           {"page": None, "download": None, "path": "/v1/reports/rep_1/runs/"
                                                                    "rrun_1/download"})
    assert len(text) <= summary.MAX_MESSAGE_CHARS
    assert "more sections" in text and "File: big.html (2.0 kB)" in text
    assert text.rstrip().endswith("/v1/reports/rep_1/runs/rrun_1/download.")


# -- a run that names its own period ------------------------------------------------------

def test_run_now_takes_a_period_for_this_run_only():
    app, service, clock, _ = make()
    record = service.create(report())
    plain = service.run_now(caller(app), record.id)
    assert plain["period"] == {"start": "2026-12-20T12:00:00Z", "end": "2026-12-21T12:00:00Z"}
    assert plain["range"] is None
    wide = service.run_now(caller(app), record.id, period={"start": "-30d", "end": "now"})
    assert wide["status"] == "succeeded" and wide["range"] == {"start": "-30d", "end": "now"}
    assert wide["period"] == {"start": "2026-11-21T12:00:00Z", "end": "2026-12-21T12:00:00Z"}
    fixed = service.run_now(caller(app), record.id, period={
        "start": "2026-12-21T11:00:00Z", "end": "2026-12-21T11:10:00Z"})
    assert fixed["period"] == {"start": "2026-12-21T11:00:00Z", "end": "2026-12-21T11:10:00Z"}
    counted = service.download(record.id, fixed["id"])[2].decode("utf-8")
    assert "2026-12-21T11:00:00Z" in counted and "2026-12-21T11:10:00Z" in counted
    # the stored report keeps its own period, and the schedule uses it
    assert service.view(service.get(record.id))["range"] == {"start": "-24h", "end": "now"}
    clock.now = NOW + DAY
    assert service.tick()[0]["period"] == {"start": "2026-12-21T08:00:00Z",
                                           "end": "2026-12-22T08:00:00Z"}


@pytest.mark.parametrize("period, words", [
    ({"start": "now", "end": "-1d"}, "range.start must be before range.end"),
    ({"start": "yesterday"}, "range.start is not a time"),
    ({"start": "-1d", "until": "now"}, "unknown key: until"),
    ("last week", "range must be an object"),
])
def test_a_period_that_makes_no_sense_is_refused_before_anything_runs(period, words):
    app, service, _, _ = make()
    record = service.create(report())
    with pytest.raises(ValidationError) as caught:
        service.run_now(caller(app), record.id, period=period)
    assert words in str(caught.value)
    assert service.runs(record.id)[1] == 0
