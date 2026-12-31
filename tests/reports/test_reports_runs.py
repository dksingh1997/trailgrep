"""Who a scheduled report runs as, the data scope, delivery, failures and kept runs."""

import email
import io
import zipfile
from email import policy

import pytest

from trailgrep.auth import Principal
from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import ReportService
from trailgrep.sinks.errors import TransportError
from trailgrep.store import NotFoundError
from test_reports_service import (DAY, NOW, Wire, caller, mail_sink, make, person,
                                  report)


# -- who a scheduled run is for -----------------------------------------------------------

def test_a_scheduled_run_goes_through_app_query_as_the_owner():
    app, service, clock, _ = make()
    ana = person(app)
    service.create(report(), actor=ana)
    seen = []
    plain = app.query

    def query(request, text, **options):
        seen.append((request.principal.kind, request.principal.user_id,
                     sorted(request.access.role_names), request.source, options.get("source")))
        return plain(request, text, **options)
    app.query = query
    clock.now = NOW + DAY
    ran = service.tick()
    assert ran[0]["status"] == "succeeded" and ran[0]["ran_as"] == "ana"
    assert seen == [("user", ana.user_id, ["analyst"], "report", "report")] * 2
    assert app.audit_log[-1]["actor"]["user_id"] == ana.user_id


@pytest.mark.parametrize("what, reason", [
    ("disable", "the account is disabled"),
    ("delete", "the account no longer exists"),
    ("demote", "no longer holds dashboards:write"),
])
def test_when_the_owner_is_gone_or_lost_access_the_run_fails_with_that_reason(what, reason):
    app, service, clock, wire = make()
    mail_sink(app)
    ana = person(app)
    record = service.create(report(delivery={"type": "email", "sink": "mail"}), actor=ana)
    if what == "disable":
        app.auth.disable_user(ana.user_id)
    elif what == "delete":
        app.auth.delete_user(ana.user_id)
    else:
        app.auth.set_roles(ana.user_id, ["reader"])
    calls = []
    app.query = lambda *args, **options: calls.append(args) or pytest.fail("must not query")
    clock.now = NOW + DAY
    ran = service.tick()
    assert len(ran) == 1 and ran[0]["status"] == "failed"
    assert ran[0]["ran_as"] == "ana" and reason in ran[0]["error"]
    assert "Take ownership" in ran[0]["error"]
    assert ran[0]["files"] == [] and wire.requests == [] and calls == []
    assert service.tick() == []                       # recorded once, not every minute
    assert service.state(service.get(record.id))["last_status"] == "failed"
    assert app.audit_log[-1]["outcome"] == "failure"
    # The audit log is told what failed as one word. The sentence stays on the run.
    detail = app.audit_log[-1]["detail"]
    assert detail["code"] == "owner_cannot_run" and "error" not in detail
    with pytest.raises(NotFoundError):
        service.download(record.id, ran[0]["id"])


def test_a_report_saved_with_an_api_key_stops_when_the_key_is_revoked():
    app, service, clock, _ = make()
    ana = person(app)
    _, key = app.auth.keys.create(ana.user_id, "reports")
    holder = Principal("api_key", user_id=ana.user_id, username="ana", key_id=key.id)
    record = service.create(report(), actor=holder)
    assert record.body["owner_key_id"] == key.id
    clock.now = NOW + DAY
    assert service.tick()[0]["status"] == "succeeded"
    app.auth.keys.revoke(key.id)
    clock.now = NOW + 2 * DAY
    ran = service.tick()
    assert ran[0]["status"] == "failed"
    assert "the API key the report was saved with was revoked" in ran[0]["error"]


def test_taking_ownership_makes_the_schedule_run_as_the_new_owner():
    app, service, clock, _ = make()
    ana, ben = person(app, "ana"), person(app, "ben")
    record = service.create(report(), actor=ana)
    app.auth.disable_user(ana.user_id)
    service.take_ownership(record.id, ben)
    clock.now = NOW + DAY
    ran = service.tick()
    assert ran[0]["status"] == "succeeded" and ran[0]["ran_as"] == "ben"


def test_run_now_and_preview_run_as_the_caller_not_the_owner():
    app, service, _, wire = make()
    ana, ben = person(app, "ana"), person(app, "ben")
    record = service.create(report(), actor=ana)
    run = service.run_now(caller(app, ben), record.id)
    assert run["ran_as"] == "ben" and run["trigger"] == "manual" and run["scheduled_for"] is None
    assert run["period"]["end"] == "2026-12-21T12:00:00Z"
    before = service.runs(record.id)[1]
    shown = service.preview(caller(app, ben), report(format="csv"))
    assert shown["ran_as"] == "ben" and shown["errors"] == 0 and shown["error"] is None
    assert [item["name"] for item in shown["files"]] == ["01-events.csv", "02-by-action.csv"]
    assert shown["files"][0]["text"] == "count\r\n30\r\n"
    assert service.runs(record.id)[1] == before and wire.requests == []


# -- the data scope, with the real app ----------------------------------------------------

@pytest.fixture
def scoped(tmp_path):
    """The server app with the fake engine: its `query` applies the data scope."""
    # The real app, on purpose: when it cannot be built these tests fail, they are not
    # skipped, because they are the ones that show the data scope being applied.
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server.app import App
    app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW + DAY,
              env={}, service_modules=[], route_modules=[], log=lambda message: None)
    rows = []
    for number in range(6):
        rows.append({"_time": "2026-12-22T07:%02d:00.000Z" % number,
                     "team": "a" if number % 2 == 0 else "b",
                     "user": {"name": "user%d" % number,
                              "email": "u%d@example.com" % number}})
    app.engine.add("main", rows)
    app.engine.add("other", [{"_time": "2026-12-22T07:30:00.000Z", "team": "a",
                              "user": {"name": "zed", "email": "zed@example.com"}}])
    app.store.create("roles", {"name": "team-a",
                               "permissions": ["query:run", "dashboards:read",
                                               "dashboards:write"],
                               "indexes": ["ma*"], "restriction_filter": "team=a",
                               "masked_fields": ["user.email"]})
    user = app.auth.create_user("ann", roles=["team-a"])
    ann = Principal("user", user_id=user.id, username="ann")
    service = ReportService(app, transport=Wire(), runs=RunLog())
    yield app, service, ann
    service.stop()
    app.close()


def test_the_owners_data_scope_limits_what_a_scheduled_report_holds(scoped):
    app, service, ann = scoped
    body = report(format="json", range={"start": "-24h", "end": "now"}, sections=[
        {"title": "Rows", "query": "* | fields team, user.name", "kind": "table"},
        {"title": "Teams", "query": "* | stats count() by team", "kind": "table"}])
    service.create(dict(body, name="Ann's"), actor=ann)
    service.create(dict(body, name="System's"), actor=Principal.system())
    made = app.store.list_all("reports")
    for record in made:                                  # saved today; make 08:00 count
        app.store.mutate("reports", record.id, lambda found: found.update(
            {"scheduled_from": "2026-12-21T00:00:00Z"}))
    ran = {run["report_name"]: run for run in service.tick()}
    assert ran["Ann's"]["status"] == "succeeded" and ran["Ann's"]["ran_as"] == "ann"
    mine = service.download(ran["Ann's"]["report_id"], ran["Ann's"]["id"])[2].decode("utf-8")
    assert '"b"' not in mine and "zed" not in mine and "example.com" not in mine
    assert "user0" in mine and "user2" in mine and "user4" in mine and "user1" not in mine
    full = service.download(ran["System's"]["report_id"],
                            ran["System's"]["id"])[2].decode("utf-8")
    assert "user1" in full and "zed" in full


def test_a_query_outside_the_owners_scope_fails_the_run_with_the_reason(scoped):
    app, service, ann = scoped
    hidden = service.create(report(name="Masked", sections=[
        {"query": "* | stats count() by user.email"}]), actor=ann)
    outside = service.create(report(name="Other index", sections=[
        {"query": "_index=other | count"}]), actor=ann)
    for record in (hidden, outside):
        app.store.mutate("reports", record.id, lambda found: found.update(
            {"scheduled_from": "2026-12-21T00:00:00Z"}))
    ran = {run["report_name"]: run for run in service.tick()}
    assert ran["Masked"]["status"] == "failed"
    assert "Your role hides the field user.email" in ran["Masked"]["error"]
    assert ran["Other index"]["status"] == "failed" and ran["Other index"]["error"]
    kept = service.download(outside.id, ran["Other index"]["id"])[2].decode("utf-8")
    assert "zed" not in kept and "This part could not be run" in kept


# -- delivery -----------------------------------------------------------------------------

def test_email_delivery_attaches_the_output_and_sends_only_through_the_transport():
    app, service, clock, wire = make()
    mail_sink(app)
    record = service.create(report(format="csv", description="Daily numbers",
                                   delivery={"type": "email", "sink": "mail",
                                             "subject": "Sign-ins"}))
    clock.now = NOW + DAY
    run = service.tick()[0]
    assert run["status"] == "delivered"
    assert run["delivery"] == {"type": "email", "sink": "mail", "sink_type": "email",
                               "output": "attached", "status": "delivered",
                               "detail": "Sent to 2 recipients.", "sent": 1}
    assert len(wire.requests) == 1
    sent = wire.requests[0]
    assert sent.kind == "smtp" and sent.url == "smtp://smtp.example.com:587"
    assert sent.meta["recipients"] == ["security@example.com", "audit@example.com"]
    assert sent.meta["password"] == "s3cr3t-mail-pass" and sent.timeout == 30
    message = email.message_from_bytes(sent.body, policy=policy.default)
    assert message["Subject"] == "[Trailgrep] Sign-ins (2026-12-22)"
    assert message["Auto-Submitted"] == "auto-generated"
    text = message.get_body(("plain",)).get_content()
    assert "Daily numbers" in text and "Period: 2026-12-21T08:00:00Z to 2026-12-22T08:00:00Z" \
        in text
    attached = {part.get_filename(): part.get_payload(decode=True)
                for part in message.iter_attachments()}
    assert sorted(attached) == ["01-events.csv", "02-by-action.csv"]
    assert attached["01-events.csv"] == service.download(record.id, run["id"],
                                                         "01-events.csv")[2]
    assert "s3cr3t-mail-pass" not in repr(run) and "s3cr3t-mail-pass" not in repr(
        service.view(record))


def test_object_storage_delivery_writes_one_object_per_file():
    app, service, clock, wire = make()
    app.store.create("sinks", {"name": "archive", "type": "objstore",
                               "config": {"url": "s3://example-archive/trailgrep"}})
    service.create(report(format="csv", delivery={"type": "objstore", "sink": "archive",
                                                  "prefix": "evidence/2026"}))
    clock.now = NOW + DAY
    run = service.tick()[0]
    assert run["status"] == "delivered" and run["delivery"]["sent"] == 2
    assert run["delivery"]["detail"] == ("Stored 2 objects under "
                                         "evidence/2026/sign-in-review/20261222-0800.")
    assert [(item.method, item.kind, item.meta["key"]) for item in wire.requests] == [
        ("PUT", "objstore", "evidence/2026/sign-in-review/20261222-0800/01-events.csv"),
        ("PUT", "objstore", "evidence/2026/sign-in-review/20261222-0800/02-by-action.csv")]
    assert {item.meta["store_url"] for item in wire.requests} == {"s3://example-archive/trailgrep"}
    assert wire.requests[0].body == b"count\r\n30\r\n"


def test_a_delivery_that_fails_is_recorded_once_with_secrets_masked():
    app, service, clock, _ = make()
    mail_sink(app)
    service.transport = wire = Wire(error=TransportError(
        "login as mailer with s3cr3t-mail-pass was refused"))
    record = service.create(report(delivery={"type": "email", "sink": "mail"}))
    clock.now = NOW + DAY
    run = service.tick()[0]
    assert run["status"] == "failed" and run["delivery"]["status"] == "failed"
    assert "could not be sent" in run["error"] and "s3cr3t-mail-pass" not in run["error"]
    assert len(wire.requests) == 1 and service.tick() == []   # one attempt, no repeat
    assert service.download(record.id, run["id"])[2].startswith(b"<!DOCTYPE html>")
    refused = Wire(status=550)
    service.transport = refused
    again = service.run_now(caller(app), record.id)
    assert again["status"] == "failed" and "SMTP 550" in again["error"]
    quiet = service.run_now(caller(app), record.id, send=False)
    assert quiet["status"] == "succeeded" and quiet["delivery"] is None
    assert len(refused.requests) == 1


def test_a_sink_that_was_removed_or_disabled_fails_the_delivery_not_the_service():
    app, service, clock, wire = make()
    sink = mail_sink(app)
    record = service.create(report(delivery={"type": "email", "sink": "mail"}))
    app.store.mutate("sinks", sink.id, lambda body: body.update({"enabled": False}))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["error"] == "The sink mail is disabled."
    app.store.delete("sinks", sink.id)
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["error"] == "The sink mail no longer exists."
    assert wire.requests == []


# -- failures and kept runs ---------------------------------------------------------------

def test_a_part_that_fails_makes_the_run_failed_and_nothing_is_sent():
    app, service, clock, wire = make()
    mail_sink(app)
    record = service.create(report(
        delivery={"type": "email", "sink": "mail"},
        sections=[{"title": "Fine", "query": "* | count", "kind": "stat"},
                  {"title": "Broken", "query": "* | lookup no_such_table ecs.user.name"}]))
    clock.now = NOW + DAY
    run = service.tick()[0]
    assert run["status"] == "failed" and run["errors"] == 1
    assert run["error"].startswith("Broken: ") and run["delivery"] is None
    assert wire.requests == []
    page = service.download(record.id, run["id"])[2].decode("utf-8")
    assert "This part could not be run" in page


def test_a_dashboard_section_runs_its_panels_and_needs_the_dashboards_service():
    from trailgrep.dashboards.service import create as dashboards
    app, service, _, _ = make()
    app.services["dashboards"] = boards = dashboards(app)
    board = boards.create({"name": "Sign-ins", "panels": [
        {"title": "Total", "query": "* | count", "chart": "stat"},
        {"title": "Actions", "query": "* | stats count() by ecs.event.action", "chart": "bar"}]})
    record = service.create(report(format="json", range={"start": "-1h", "end": "now"},
                                   sections=[{"dashboard_id": board.id}]))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "succeeded"
    shown = service.download(record.id, run["id"])[2].decode("utf-8")
    assert '"title": "Sign-ins"' in shown and '"value": 30' in shown
    del app.services["dashboards"]
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and "dashboards service is not running" in run["error"]


def test_only_the_last_runs_are_kept_and_a_pruned_time_is_not_run_again():
    app, service, clock, _ = make(keep=3)
    record = service.create(report())
    clock.now = NOW + DAY
    scheduled = service.tick()[0]
    made = [service.run_now(caller(app), record.id)["id"] for _ in range(4)]
    runs, total = service.runs(record.id)
    assert total == 3 and [run["id"] for run in runs] == made[:0:-1]
    with pytest.raises(NotFoundError) as caught:
        service.run(record.id, scheduled["id"])
    assert "Only the last 3 runs" in str(caught.value)
    assert service.log.files(scheduled["id"]) == []
    assert service.tick() == []                        # its time is still remembered
    assert service.runs(record.id, limit=2, offset=2)[0][0]["id"] == made[1]


def test_download_gives_the_file_a_named_file_or_a_zip_of_all():
    app, service, _, _ = make()
    record = service.create(report(format="csv"))
    other = service.create(report(name="Other"))
    run = service.run_now(caller(app), record.id)
    name, content_type, data = service.download(record.id, run["id"])
    assert name == "sign-in-review-202612211200.zip" and content_type == "application/zip"
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert archive.namelist() == ["01-events.csv", "02-by-action.csv"]
    assert service.download(record.id, run["id"], "02-by-action.csv")[1].startswith("text/csv")
    with pytest.raises(NotFoundError):
        service.download(record.id, run["id"], "../secrets")
    with pytest.raises(NotFoundError):
        service.download(other.id, run["id"])           # a run belongs to its report
    assert data == service.download(record.id, run["id"])[2]
