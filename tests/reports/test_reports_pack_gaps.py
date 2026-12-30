"""What an item of a compliance pack does not hold reaches the run that carries it.

An item of a pack is a part of the report. Four things can keep it from being what the
pack asks for: its row limit cut the table, its table of audit changes lacks changes
that still wait to be indexed, the search of the audit trail behind it stopped at the
scan limit, or its query could not be run. The same faults in a section of the report's
own were always said on the run; inside a pack the run was `delivered` and `complete`.

Each of the four is checked here in every format, through a manual run, the schedule and
a preview: the run is never a plain success, the files that are kept say why, and only
the item that kept its limit of rows is sent (marked), as a section of the same kind is.
"""

import csv
import io
import json

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.compliance.service import ComplianceService
from trailgrep.reports.service import ReportService
from test_reports_service import NOW, Clock, Wire, caller, mail_sink

HOUR = {"start": "-1h", "end": "now"}
ACTOR = {"id": "usr_probe", "name": "probe", "type": "user"}
FORMATS = ["html", "csv", "json"]

PACK = """
id: demo
title: Demo
framework: Demo framework
version: 1
summary: A pack for tests.
controls:
  - id: "1.1"
    title: Sign-ins are recorded
    description: Sign-ins leave a record that names the person.
    rule_tags: [attack.initial-access]
    evidence:
%s
"""
BY_USER = """      - id: by-user
        title: Sign-ins by user
        type: query
        query: "* | stats count() by ecs.user.name"
        limit: %d
"""
LATEST = """      - id: latest
        title: Latest sign-ins
        type: query
        query: "* | fields _time, ecs.user.name"
"""
TOTAL = """      - id: total
        title: All sign-ins
        type: query
        query: "* | count"
"""
BROKEN = """      - id: owners
        title: Sign-ins with the owner of the host
        type: query
        query: "* | lookup asset_owners ecs.user.name | stats count() by owner"
"""
RULE_CHANGES = """      - id: rule-changes
        title: Changes of detection rules
        type: platform
        source: rule_changes
"""


def events(count):
    return [{"_time": "2026-12-21T11:%02d:%02d.000Z" % (n // 60 % 60, n % 60),
             "_type": "okta:system", "ecs": {"user": {"name": "user%04d" % n}}}
            for n in range(count)]


def changes(count):
    """Rule changes as the audit index holds them, one a minute."""
    return [{"_time": "2026-12-21T11:%02d:00.000Z" % minute, "event_id": "aud_%05d" % minute,
             "action": "rule.update", "outcome": "success",
             "actor": {"id": "usr_probe", "name": "probe"},
             "target": {"kind": "rule", "id": "rule-%05d" % minute, "name": "Rule %d" % minute},
             "changed": ["severity"]} for minute in range(1, count + 1)]


def waits(app, *actions):
    """Audit events of the last hour that still wait to be indexed."""
    clock, app.store.clock = app.store.clock, lambda: app.now() - 600
    with app.store.transaction() as conn:
        for action in actions:
            app.store._audit_event(conn, dict(ACTOR), action, None, "success")
    app.store.clock = clock


def make(tmp_path, items, count=8, scan=None):
    """An app with `count` sign-ins of as many users in the last hour, a compliance
    service that reads the pack `demo` (with `items`) from a folder, and a reports
    service that sends mail over a wire that records it."""
    folder = tmp_path / "packs"
    folder.mkdir()
    (folder / "pack.demo.yaml").write_text(PACK % items, encoding="utf-8")
    clock = Clock()
    app = FakeApp(now=clock)
    app.engine.add("main", events(count))
    # The audit index is there, with an event that is no change of a rule.
    app.engine.add("audit", [{"_time": "2026-12-21T11:00:30.000Z", "event_id": "aud_0",
                              "action": "user.create", "outcome": "success",
                              "actor": {"id": "usr_probe", "name": "probe"}}])
    plain = app.query

    def query(request, text, start=None, end=None, limit=100, max_scan=None, source="api",
              after=None):
        # The fake app runs a query on the engine as it is written; the server reads
        # `_audit` from the engine's `audit` index.
        return plain(request, text.replace("_index=_audit ", "_index=audit "), start=start,
                     end=end, limit=limit, max_scan=scan if scan is not None else max_scan,
                     source=source, after=after)
    app.query = query
    app.services["compliance"] = ComplianceService(app, folder=str(folder))
    wire = Wire()
    service = ReportService(app, transport=wire)
    app.services["reports"] = service
    mail_sink(app)
    return app, service, wire, clock


def report(sections, fmt="html", period=HOUR):
    return {"name": "Evidence", "schedule": "daily 08:00", "timezone": "UTC", "format": fmt,
            "range": dict(period), "sections": sections,
            "delivery": {"type": "email", "sink": "mail"}}


def ran(app, service, fmt="html"):
    record = service.create(report([{"pack": "demo"}], fmt))
    return service.run_now(caller(app), record.id)


def kept(service, run):
    return {item["name"]: item["data"].decode("utf-8") for item in service.log.files(run["id"])}


def named(files, ending):
    (name,) = [name for name in files if name.endswith(ending)]
    return list(csv.reader(io.StringIO(files[name])))


def item_of(files, ident):
    found = json.loads(next(iter(files.values())))
    (item,) = [item for item in found["sections"][0]["evidence"]["controls"][0]["items"]
               if item["id"] == ident]
    return item


# -- the same faults in a section of the report's own, and a pack that is whole -----------------

def test_a_failing_query_as_a_section_of_its_own_fails_the_run(tmp_path):
    app, service, wire, _ = make(tmp_path, TOTAL)
    record = service.create(report([
        {"title": "Owners",
         "query": "* | lookup asset_owners ecs.user.name | stats count() by owner"}]))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["errors"] == 1 and run["complete"] is False
    assert wire.requests == []


def test_a_cut_table_as_a_section_of_its_own_is_said_on_the_run(tmp_path):
    app, service, wire, _ = make(tmp_path, TOTAL)
    record = service.create(report([
        {"title": "By user", "query": "* | stats count() by ecs.user.name", "limit": 2}]))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "delivered" and run["complete"] is False
    assert [(part["kept"], part["of"]) for part in run["cut"]] == [(2, 8)]


def test_a_pack_whose_items_hold_everything_is_a_complete_run(tmp_path):
    app, service, wire, _ = make(tmp_path, BY_USER % 200 + TOTAL + RULE_CHANGES)
    app.engine.add("audit", changes(3))
    run = ran(app, service)
    assert run["status"] == "delivered" and run["complete"] is True and run["errors"] == 0
    assert run["cut"] == [] and run["incomplete"] == [] and len(wire.requests) == 1


def test_a_pack_item_at_the_scan_limit_fails_the_run(tmp_path):
    app, service, wire, _ = make(tmp_path, LATEST, scan=2)
    run = ran(app, service)
    assert run["status"] == "failed" and run["complete"] is False
    # An item is a part under the control that prints it.
    assert [part["id"] for part in run["incomplete"]] == ["sec_01.1.1.latest"]
    assert wire.requests == []


# -- the four gaps, in every format -------------------------------------------------------------

@pytest.mark.parametrize("fmt", FORMATS)
def test_an_item_that_kept_its_limit_of_rows_is_sent_and_marked(tmp_path, fmt):
    app, service, wire, _ = make(tmp_path, BY_USER % 2)
    run = ran(app, service, fmt)
    assert run["status"] == "delivered" and run["complete"] is False and run["errors"] == 0
    assert [(part["id"], part["kept"], part["of"], part["at_least"]) for part in run["cut"]] == [
        ("sec_01.1.1.by-user", 2, 8, False)]
    assert len(wire.requests) == 1
    files = kept(service, run)
    if fmt == "html":
        (page,) = files.values()
        assert "Only the first 2 rows are shown, of the 8 the query returned." in page
    elif fmt == "csv":
        assert named(files, "by-user-rows-left-out.csv") == [
            ["rows_kept", "rows_returned", "rows_left_out"], ["2", "8", "6"]]
    else:
        item = item_of(files, "by-user")
        assert item["truncated"] is True and item["total_rows"] == 8 and len(item["rows"]) == 2


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_table_of_changes_that_lacks_waiting_changes_fails_the_run(tmp_path, fmt):
    app, service, wire, _ = make(tmp_path, RULE_CHANGES)
    app.engine.add("audit", changes(1))
    waits(app, "rule.update", "rule.delete")
    run = ran(app, service, fmt)
    assert run["status"] == "failed" and run["complete"] is False and run["errors"] == 1
    assert [(part["id"], part["code"]) for part in run["incomplete"]] == [
        ("sec_01.1.1.rule-changes", "partial_result")]
    assert "are not in this table: 2." in run["error"]
    assert wire.requests == [] and run["delivery"] is None
    files = kept(service, run)
    if fmt == "html":
        (page,) = files.values()
        assert "are not in this table: 2." in page and "Partial" in page
    elif fmt == "csv":
        notice = named(files, "rule-changes-incomplete.csv")
        assert notice[0] == ["incomplete", "reason"] and notice[1][0] == "partial_result"
        assert "are not in this table: 2." in notice[1][1]
    else:
        item = item_of(files, "rule-changes")
        # The row limit cut nothing: the table lacks rows for another reason.
        assert item["status"] == "partial" and item["truncated"] is False
        assert len(item["rows"]) == 1


def test_a_table_of_changes_with_no_row_that_lacks_changes_is_not_given_as_empty(tmp_path):
    app, service, wire, _ = make(tmp_path, RULE_CHANGES)
    waits(app, "rule.delete")
    run = ran(app, service, "json")
    assert run["status"] == "failed" and wire.requests == []
    item = item_of(kept(service, run), "rule-changes")
    assert item["status"] == "partial" and item["rows"] == []
    assert "does not mean that there are none" in item["note"]


@pytest.mark.parametrize("fmt", FORMATS)
def test_an_audit_search_that_stopped_at_the_scan_limit_fails_the_run(tmp_path, fmt):
    app, service, wire, _ = make(tmp_path, RULE_CHANGES, scan=2)
    app.engine.add("audit", changes(8))
    run = ran(app, service, fmt)
    assert run["status"] == "failed" and run["complete"] is False
    assert [(part["id"], part["code"]) for part in run["incomplete"]] == [
        ("sec_01.1.1.rule-changes", "partial_result")]
    assert wire.requests == []
    files = kept(service, run)
    if fmt == "html":
        (page,) = files.values()
        assert "so changes may be missing" in page and "Partial" in page
    elif fmt == "csv":
        assert named(files, "rule-changes-incomplete.csv")[1][0] == "partial_result"
    else:
        item = item_of(files, "rule-changes")
        assert item["status"] == "partial" and item["meta"]["partial"] is True


@pytest.mark.parametrize("fmt", FORMATS)
def test_an_item_whose_query_could_not_be_run_fails_the_run(tmp_path, fmt):
    app, service, wire, _ = make(tmp_path, TOTAL + BROKEN)
    run = ran(app, service, fmt)
    assert run["status"] == "failed" and run["errors"] == 1 and run["complete"] is False
    # The run names the item, as it names a section of its own that failed.
    assert "Sign-ins with the owner of the host" in run["error"]
    assert wire.requests == [] and run["delivery"] is None
    files = kept(service, run)
    if fmt == "html":
        (page,) = files.values()
        assert "Could not be run" in page
    elif fmt == "csv":
        index = named(files, "demo-evidence-index.csv")
        assert [row[5] for row in index[1:]] == ["Collected", "Could not be run"]
    else:
        assert item_of(files, "owners")["status"] == "error"
        assert item_of(files, "total")["status"] == "collected"


# -- the other ways to a run ----------------------------------------------------------------------

@pytest.mark.parametrize("items, status, sent, lists", [
    (TOTAL + BROKEN, "failed", 0, (1, 0, 0)), (RULE_CHANGES, "failed", 0, (1, 1, 0)),
    (BY_USER % 2, "delivered", 1, (0, 0, 1))])
def test_the_same_through_the_schedule(tmp_path, items, status, sent, lists):
    app, service, wire, clock = make(tmp_path, items)
    # The day before the scheduled time, which holds the sign-ins.
    record = service.create(report([{"pack": "demo"}], period={"start": "-1d", "end": "now"}))
    clock.now = NOW + 20 * 3600 + 30                    # the next day, 08:00:30
    if items == RULE_CHANGES:
        waits(app, "rule.update")
    (run,) = service.tick()
    assert run["report_id"] == record.id and run["trigger"] == "schedule"
    assert run["status"] == status and run["complete"] is False
    assert (run["errors"], len(run["incomplete"]), len(run["cut"])) == lists
    assert len(wire.requests) == sent
    # The next tick neither runs the slot again nor sends anything.
    clock.now += 60
    assert service.tick() == [] and len(wire.requests) == sent


@pytest.mark.parametrize("items, key", [
    (BY_USER % 2, "cut"), (RULE_CHANGES, "incomplete"), (TOTAL + BROKEN, "error")])
def test_a_preview_says_the_same_as_a_run(tmp_path, items, key):
    app, service, wire, _ = make(tmp_path, items)
    if items == RULE_CHANGES:
        waits(app, "rule.update")
    found = service.preview(caller(app), report([{"pack": "demo"}]))
    assert found["complete"] is False and found[key]
    assert wire.requests == []
