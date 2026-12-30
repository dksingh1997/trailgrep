"""The reports service: saving, the schedule, who a run is for, delivery, kept runs."""

import email
import io
import zipfile
from email import policy

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import NotOwner, ReportService, create
from trailgrep.sinks.model import Response as Sent
from trailgrep.store import NotFoundError, ValidationError

NOW = 1797854400.0   # Monday 2026-12-21T12:00:00Z
DAY = 86400.0


class Clock(object):
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


class Wire(object):
    """A transport that records what it was asked to send and sends nothing."""

    def __init__(self, status=None, error=None):
        self.requests = []
        self.status = status
        self.error = error

    def __call__(self, request):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        return Sent(self.status or (250 if request.kind == "smtp" else 200), {}, b"")


def make(keep=20, runs=None):
    clock = Clock()
    app = FakeApp(now=clock)
    events = []
    for minute in range(30):
        events.append({
            "_time": "2026-12-21T11:%02d:00.000Z" % minute, "_type": "okta:system",
            "ecs": {"event": {"action": "user-login" if minute % 2 else "mfa-reset"},
                    "user": {"name": "user%d" % (minute % 4)}}})
    app.engine.add("main", events)
    wire = Wire()
    service = ReportService(app, transport=wire, runs=runs, keep=keep)
    app.services["reports"] = service
    return app, service, clock, wire


def person(app, name="ana", *roles):
    user = app.auth.create_user(name, roles=list(roles or ["analyst"]))
    return Principal("user", user_id=user.id, username=name)


def caller(app, principal=None):
    principal = principal or Principal.system()
    found = Request.build("POST", "/v1/reports/x/run", principal=principal)
    found.access = AllowAll(principal) if principal.kind == "system" \
        else app.access.context(principal)
    return found


def report(**changes):
    body = {"name": "Sign-in review", "schedule": "daily 08:00", "timezone": "UTC",
            "sections": [{"title": "Events", "query": "* | count", "kind": "stat"},
                         {"title": "By action", "query": "* | stats count() by ecs.event.action",
                          "kind": "bar"}]}
    body.update(changes)
    return body


def mail_sink(app, **config):
    settings = {"smtp_host": "smtp.example.com", "from": "trailgrep@example.com",
                "to": ["security@example.com", "audit@example.com"],
                "username": "mailer", "password": "s3cr3t-mail-pass"}
    settings.update(config)
    return app.store.create("sinks", {"name": "mail", "type": "email", "config": settings})


# -- saving -----------------------------------------------------------------------------

def test_create_fills_defaults_and_records_the_owner():
    app, service, _, _ = make()
    ana = person(app)
    record = service.create(report(schedule="Weekly  mon 8:05"), actor=ana)
    body = record.body
    assert body["schedule"] == "weekly monday 08:05" and body["timezone"] == "UTC"
    assert body["format"] == "html" and body["delivery"] is None and body["enabled"] is True
    assert body["range"] == {"start": "-7d", "end": "now"}
    assert [section["id"] for section in body["sections"]] == ["sec_01", "sec_02"]
    assert (body["owner"], body["owner_id"], body["owner_key_id"]) == ("ana", ana.user_id, None)
    assert body["scheduled_from"] == "2026-12-21T12:00:00Z"
    view = service.view(record)
    assert view["schedule_text"] == "Every Monday at 08:05 UTC"
    assert view["next_run_at"] == "2026-12-28T08:05:00Z"
    assert view["last_run_at"] is None and view["last_status"] is None
    assert view["owner"] == "ana" and view["section_count"] == 2


@pytest.mark.parametrize("change, field", [
    ({"schedule": "hourly"}, "schedule"),
    ({"schedule": "daily 25:00"}, "schedule"),
    ({"schedule": "monthly 32 08:00"}, "schedule"),
    ({"timezone": "Mars/Olympus"}, "timezone"),
    ({"format": "pdf"}, "format"),
    ({"sections": []}, "sections"),
    ({"sections": [{"query": "* | count", "dashboard_id": "dash_1"}]}, "sections.0"),
    ({"sections": [{"query": "* | stats count( by"}]}, "sections.0.query"),
    ({"sections": [{"query": "* | count", "kind": "gauge"}]}, "sections.0.kind"),
    ({"sections": [{"dashboard_id": "dash_missing"}]}, "sections.0.dashboard_id"),
    ({"delivery": {"type": "email", "sink": "nowhere"}}, "delivery.sink"),
    ({"delivery": {"type": "fax", "sink": "mail"}}, "delivery.type"),
    ({"range": {"start": "now", "end": "-1h"}}, "range"),
    ({"name": ""}, "name"),
])
def test_a_report_that_cannot_run_is_refused_on_save(change, field):
    app, service, _, _ = make()
    mail_sink(app)
    with pytest.raises(ValidationError) as caught:
        service.create(report(**change))
    assert caught.value.field == field, caught.value


def test_delivery_needs_a_sink_of_the_matching_type():
    app, service, _, _ = make()
    mail_sink(app)
    with pytest.raises(ValidationError) as caught:
        service.create(report(delivery={"type": "objstore", "sink": "mail"}))
    assert "needs a sink of type objstore" in str(caught.value)
    kept = service.create(report(delivery={"type": "email", "sink": "mail"}))
    assert kept.body["delivery"] == {"type": "email", "sink": "mail"}


def test_only_the_owner_changes_a_report_until_someone_takes_ownership():
    app, service, _, _ = make()
    ana, ben = person(app, "ana"), person(app, "ben")
    record = service.create(report(), actor=ana)
    with pytest.raises(NotOwner) as caught:
        service.update(record.id, report(sections=[{"query": "_index=secret | count"}]),
                       actor=ben)
    assert caught.value.status == 403 and "take-ownership" in str(caught.value)
    assert service.get(record.id).body["owner"] == "ana"
    taken = service.take_ownership(record.id, ben)
    assert (taken.body["owner"], taken.body["owner_id"]) == ("ben", ben.user_id)
    changed = service.update(record.id, {"description": "Weekly"}, actor=ben, partial=True)
    assert changed.body["description"] == "Weekly" and changed.body["owner"] == "ben"
    assert changed.body["sections"] == record.body["sections"]
    with pytest.raises(NotOwner):
        service.update(record.id, {"enabled": False}, actor=ana, partial=True)


def test_list_filters_and_delete_forgets_the_runs():
    app, service, _, _ = make()
    first = service.create(report(name="Zeta"))
    service.create(report(name="Alpha sign-ins", enabled=False))
    records, total = service.list()
    assert [item.body["name"] for item in records] == ["Alpha sign-ins", "Zeta"] and total == 2
    assert [item.body["name"] for item in service.list(q="sign")[0]] == ["Alpha sign-ins"]
    assert [item.body["name"] for item in service.list(enabled=True)[0]] == ["Zeta"]
    run = service.run_now(caller(app), first.id)
    assert service.runs(first.id)[1] == 1
    service.delete(first.id)
    with pytest.raises(NotFoundError):
        service.get(first.id)
    assert service.log.get(run["id"]) is None and service.log.files(run["id"]) == []


# -- the schedule -----------------------------------------------------------------------

def test_a_report_runs_once_at_its_time_and_covers_the_period_before_it():
    app, service, clock, _ = make()
    record = service.create(report())                 # saved Monday 12:00, daily 08:00
    clock.now = NOW + 19 * 3600                       # Tuesday 07:00
    assert service.tick() == []
    clock.now = NOW + 20 * 3600 + 30                  # Tuesday 08:00:30
    ran = service.tick()
    assert len(ran) == 1
    run = ran[0]
    assert run["status"] == "succeeded" and run["trigger"] == "schedule"
    assert run["scheduled_for"] == "2026-12-22T08:00:00Z"
    assert run["period"] == {"start": "2026-12-21T08:00:00Z", "end": "2026-12-22T08:00:00Z"}
    assert run["started_at"] == "2026-12-22T08:00:30Z" and run["ran_as"] == "system"
    assert service.tick() == [] and service.tick(clock.now + 3600) == []
    state = service.state(service.get(record.id))
    assert state == {"last_run_at": "2026-12-22T08:00:30Z", "last_status": "succeeded",
                     "last_run_id": run["id"], "next_run_at": "2026-12-23T08:00:00Z",
                     "last_complete": True, "last_cut": 0, "last_incomplete": 0,
                     "last_skipped": 0}
    assert [entry["action"] for entry in app.audit_log] == ["report.run"]
    assert app.audit_log[0]["detail"]["run_id"] == run["id"]


def test_the_scheduled_time_passed_before_saving_does_not_run():
    app, service, clock, _ = make()
    service.create(report(schedule="daily 08:00"))    # 08:00 today is already behind
    assert service.tick() == []
    clock.now = NOW + 60
    assert service.tick() == []


def test_after_downtime_a_missed_schedule_runs_once_for_the_latest_time():
    app, service, clock, _ = make()
    record = service.create(report())
    clock.now = NOW + 5 * DAY + 3600                  # five scheduled times were missed
    ran = service.tick()
    assert [run["scheduled_for"] for run in ran] == ["2026-12-26T08:00:00Z"]
    assert ran[0]["period"]["end"] == "2026-12-26T08:00:00Z"
    assert service.tick() == []
    assert service.runs(record.id)[1] == 1
    clock.now = NOW + 6 * DAY                         # the next day, on time again
    assert [run["scheduled_for"] for run in service.tick()] == ["2026-12-27T08:00:00Z"]


def test_a_restart_does_not_repeat_a_time_that_already_ran(tmp_path):
    path = str(tmp_path / "reports.db")
    app, service, clock, _ = make(runs=RunLog(path))
    record = service.create(report())
    clock.now = NOW + DAY
    first = service.tick()
    assert len(first) == 1
    service.stop()
    again = ReportService(app, transport=Wire(), runs=RunLog(path))
    assert again.tick() == []
    assert [run["id"] for run in again.runs(record.id)[0]] == [first[0]["id"]]
    assert again.download(record.id, first[0]["id"])[2].startswith(b"<!DOCTYPE html>")
    again.stop()


def test_the_service_keeps_its_runs_in_the_data_folder(tmp_path):
    app = FakeApp(now=Clock(), config={"data_dir": str(tmp_path / "data")})
    service = create(app)
    assert service.log.path == str(tmp_path / "data" / "reports.db")
    assert (tmp_path / "data" / "reports.db").exists()
    service.stop()


def test_a_disabled_report_does_not_run_and_enabling_it_does_not_catch_up():
    app, service, clock, _ = make()
    record = service.create(report(enabled=False))
    clock.now = NOW + 3 * DAY
    assert service.tick() == []
    assert service.state(service.get(record.id))["next_run_at"] is None
    service.update(record.id, {"enabled": True}, partial=True)
    assert service.tick() == []                        # the times missed while off stay missed
    clock.now = NOW + 4 * DAY
    assert [run["scheduled_for"] for run in service.tick()] == ["2026-12-25T08:00:00Z"]


def test_changing_the_schedule_starts_counting_from_the_change():
    app, service, clock, _ = make()
    record = service.create(report(schedule="daily 13:00"))
    clock.now = NOW + 2 * 3600                         # Monday 14:00, 13:00 has passed
    service.update(record.id, {"schedule": "daily 09:00"}, partial=True)
    assert service.tick() == []
    service.update(record.id, {"description": "same schedule"}, partial=True)
    assert service.get(record.id).body["scheduled_from"] == "2026-12-21T14:00:00Z"
    clock.now = NOW + DAY
    assert [run["scheduled_for"] for run in service.tick()] == ["2026-12-22T09:00:00Z"]


def test_the_time_zone_decides_the_moment_including_across_a_clock_change():
    app, service, clock, _ = make()
    service.create(report(name="NY", schedule="daily 08:00", timezone="America/New_York"))
    clock.now = NOW + 30 * 60                          # 12:30 UTC is 07:30 in New York
    assert service.tick() == []
    clock.now = NOW + 3600 + 5                         # 13:00:05 UTC is 08:00:05 there
    ran = service.tick()
    assert [run["scheduled_for"] for run in ran] == ["2026-12-21T13:00:00Z"]
    clock.now = 1805198400.0 + 5                       # 2027-03-16T12:00:05Z, daylight time
    assert [run["scheduled_for"] for run in service.tick()] == ["2027-03-16T12:00:00Z"]


def test_a_monthly_report_on_day_31_runs_on_the_last_day_of_a_short_month():
    app, service, clock, _ = make()
    clock.now = 1802908800.0                           # 2027-02-18T00:00:00Z
    service.create(report(schedule="monthly 31 09:00", range={"start": "-30d", "end": "now"}))
    clock.now = 1803805200.0 - 60                      # 2027-02-28T08:59:00Z
    assert service.tick() == []
    clock.now = 1803805200.0                           # 2027-02-28T09:00:00Z
    assert [run["scheduled_for"] for run in service.tick()] == ["2027-02-28T09:00:00Z"]
    clock.now = 1803805200.0 + DAY                     # 1 March: nothing more
    assert service.tick() == []
    clock.now = 1806483600.0                           # 2027-03-31T09:00:00Z
    assert [run["scheduled_for"] for run in service.tick()] == ["2027-03-31T09:00:00Z"]


def test_one_report_that_breaks_does_not_stop_the_others():
    app, service, clock, _ = make()
    service.create(report(name="A"))
    broken = service.create(report(name="B"))
    service.create(report(name="C"))
    app.store.mutate("reports", broken.id, lambda body: body.update({"schedule": "never"}))
    clock.now = NOW + DAY
    ran = service.tick()
    assert sorted(run["report_name"] for run in ran) == ["A", "C"]
    assert any("was skipped" in line for line in app.logs) if hasattr(app, "logs") else True
