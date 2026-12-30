"""Evidence made from part of the events never reads as "nothing found" or as whole.

A query stops reading at the scan limit. The item it feeds then holds what the part
that was read gives: fewer rows than there are, or no rows at all. Such an item used to
be `empty` ("no matching events were found") or `collected`, and an item that reads the
audit trail said nothing of it. It is `partial` now, in the evidence, in each export
and in a report that holds the pack.

The server here is the real one over the fake engine, with a scan limit of three events,
so the read stops where a server's read stops.
"""

import csv
import io
import json

import pytest

from trailgrep.api import ApiError
from trailgrep.auth import Principal
from trailgrep.compliance import packs, render
from trailgrep.compliance.evidence import STATES, build
from trailgrep.compliance.service import ComplianceService
from trailgrep.engine.fake import FakeEngine
from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import ReportService
from trailgrep.server.app import App
from trailgrep.sinks.model import Response as Sent
from test_compliance_evidence import END, NOW, START, item, request

PACK = """
id: demo
title: Demo
framework: Demo framework
version: 1
summary: A pack for tests.
controls:
  - id: "1.1"
    title: Logging stays on
    description: Someone would notice when logging is switched off.
    evidence:
      - id: logging-off
        title: Logging switched off
        type: query
        query: >-
          * | where ecs.event.action = "StopLogging"
          | stats count() as times by ecs.user.name
      - id: signins
        title: Sign-ins by user
        type: query
        query: >-
          * | where ecs.event.action = "ConsoleLogin"
          | stats count() as sign_ins by ecs.user.name
      - id: counted
        title: Events by user
        type: query
        query: '* | stats count() by ecs.user.name'
      - id: first-two
        title: Users, two at most
        type: query
        limit: 2
        query: '* | stats count() by ecs.user.name | sort ecs.user.name'
      - id: first-one
        title: Sign-ins, one at most
        type: query
        limit: 1
        query: >-
          * | where ecs.event.action = "ConsoleLogin"
          | stats count() by ecs.user.name | sort ecs.user.name
      - id: nothing
        title: Nothing of this kind
        type: query
        query: 'ecs.event.action=NoSuchAction | stats count() by ecs.user.name'
      - id: access
        title: Changes to access
        type: platform
        source: access_changes
"""
SCAN_NOTE = "Read the newest 3 of 7 matching events (the scan limit is 3)"


def events():
    rows = []
    for minute in range(6):
        rows.append({"_time": "2026-12-20T10:%02d:00.000Z" % minute, "_type": "aws:cloudtrail",
                     "ecs": {"event": {"action": "ConsoleLogin", "outcome": "success"},
                             "user": {"name": "ana" if minute % 2 else "root"}}})
    rows.append({"_time": "2026-12-19T09:00:00.000Z", "_type": "aws:cloudtrail",
                 "ecs": {"event": {"action": "StopLogging", "outcome": "success"},
                         "user": {"name": "ben"}}})
    return rows


def audit_trail():
    return [{"_time": "2026-12-20T0%d:00:00.000Z" % n, "_type": "trailgrep:audit",
             "action": "user.create" if n else "role.update", "outcome": "success",
             "actor": {"name": "root"}, "target": {"kind": "users", "name": "user%d" % n}}
            for n in range(4)]


@pytest.fixture
def server(tmp_path):
    """`server(scan)` is the real app over the fake engine. With `scan` every query stops
    after that many events, as at the server's scan limit."""
    made = []

    def make(scan=None, **settings):
        config = {"data_dir": str(tmp_path / ("data%d" % len(made)))}
        if scan is not None:
            config["query_max_scan"] = scan
        config.update(settings)
        app = App(config, engine=FakeEngine(), clock=lambda: NOW,
                  env={"TRAILGREP_SECRET_KEY": "k" * 40}, service_modules=[],
                  route_modules=[], log=lambda message: None)
        made.append(app)
        app.engine.add("main", events())
        app.engine.add("audit", audit_trail())
        return app
    yield make
    for app in made:
        app.close()


def system(app):
    return request(app, access=app.access.context(Principal.system()))


def evidence_of(app, pack=PACK):
    return build(app, system(app), packs.load_pack_text(pack), START, END)


def one(evidence, name):
    return item(evidence, "1.1", name)


# -- the reported shape: no rows, from part of the events ----------------------------------------

def test_no_rows_from_part_of_the_events_is_not_given_as_nothing_found(server):
    whole = one(evidence_of(server()), "logging-off")
    assert whole["status"] == "collected" and whole["rows"] == [["ben", 1]]
    found = one(evidence_of(server(3)), "logging-off")
    assert found["rows"] == []
    assert found["status"] == "partial"
    assert "No matching events were found" not in found["note"]
    assert "no logs" not in found["note"] and "not connected" not in found["note"].lower()
    assert "does not mean that nothing matches" in found["note"] and SCAN_NOTE in found["note"]
    assert found["meta"]["partial"] is True and found["meta"]["exact"] is False
    assert found["meta"]["more"] is True and SCAN_NOTE in " ".join(found["meta"]["notes"])


def test_some_rows_from_part_of_the_events_are_not_given_as_collected(server):
    whole = one(evidence_of(server()), "signins")
    assert whole["status"] == "collected" and whole["rows"] == [["ana", 3], ["root", 3]]
    found = one(evidence_of(server(3)), "signins")
    assert found["rows"] == [["ana", 2], ["root", 1]]
    assert found["status"] == "partial"
    assert "lower bound" in found["note"] and SCAN_NOTE in found["note"]
    assert found["meta"]["partial"] is True


def test_an_item_that_reads_the_audit_trail_says_when_it_read_part_of_it(server):
    whole = one(evidence_of(server()), "access")
    assert whole["status"] == "collected" and len(whole["rows"]) == 4 and whole["meta"] is None
    found = one(evidence_of(server(3)), "access")
    assert len(found["rows"]) == 3
    assert found["status"] == "partial" and found["meta"]["partial"] is True
    assert "lower bound" in found["note"] and "scan limit is 3" in found["note"]
    assert "From the product's audit trail" in found["note"]
    # No change to a rule is in the trail: the engine found none, and read all of none.
    none = one(evidence_of(server(3), PACK.replace("access_changes", "rule_changes")), "access")
    assert none["rows"] == [] and none["status"] == "empty" and none["meta"] is None


def test_the_counts_keep_partial_items_apart(server):
    assert STATES == ("collected", "empty", "partial", "not_collected", "error")
    evidence = evidence_of(server(3))
    counts = {"collected": 2, "empty": 1, "partial": 4, "not_collected": 0, "error": 0}
    assert evidence["controls"][0]["summary"] == counts
    assert evidence["summary"] == dict(counts, controls=1, items=7, no_source=0)
    assert [found["status"] for found in evidence["controls"][0]["items"]] == [
        "partial", "partial", "collected", "collected", "partial", "empty", "partial"]
    whole = evidence_of(server())
    assert whole["summary"] == {"controls": 1, "items": 7, "collected": 6, "empty": 1,
                                "partial": 0, "not_collected": 0, "error": 0, "no_source": 0}


def test_what_the_engine_answered_whole_is_as_it_was_under_the_same_scan_limit(server):
    evidence = evidence_of(server(3))
    counted = one(evidence, "counted")                # the engine counts these itself
    assert counted["status"] == "collected" and counted["note"] == ""
    assert counted["rows"] == [["ana", 3], ["ben", 1], ["root", 3]]
    assert counted["meta"]["partial"] is False and counted["meta"]["exact"] is True
    nothing = one(evidence, "nothing")
    assert nothing["status"] == "empty" and nothing["rows"] == []
    assert "No log source is connected at all" in nothing["note"]
    assert nothing["meta"]["partial"] is False


def test_segments_left_out_of_a_read_make_the_item_partial(server):
    app = server()
    plain = app.query

    def query(request, text, **rest):
        result = plain(request, text, **rest)
        if "StopLogging" in text:
            # What the executor says when segments have no receipt: see `execute`.
            result.rows = []
            result.meta.update(partial=True, unacknowledged=True, exact=False, more=True)
            result.meta["notes"] = ["Some segments have no receipt and were omitted. A write "
                                    "may still be in progress."]
        return result
    app.query = query
    evidence = evidence_of(app)
    found = one(evidence, "logging-off")
    assert found["status"] == "partial" and found["rows"] == []
    assert found["meta"]["unacknowledged"] is True
    assert "no receipt and were omitted" in found["note"]
    assert "unacknowledged" not in one(evidence, "signins")["meta"]
    assert evidence["summary"]["partial"] == 1 and evidence["summary"]["empty"] == 1


# -- an error, and a table over its limit -----------------------------------------------------

@pytest.mark.parametrize("failure, words", [
    (ApiError(504, "search_timeout", "Search deadline exceeded."),
     "Could not be run: Search deadline exceeded."),
    (RuntimeError("the engine is away"),
     "Could not be run (RuntimeError). The details are in the server log.")])
def test_an_item_that_could_not_be_run_is_an_error_and_never_empty(server, failure, words):
    app = server()
    plain = app.query

    def query(request, text, **rest):
        if "StopLogging" in text:
            raise failure
        return plain(request, text, **rest)
    app.query = query
    evidence = evidence_of(app)
    found = one(evidence, "logging-off")
    assert found["status"] == "error" and found["note"] == words and found["rows"] == []
    assert found["total_rows"] is None
    assert evidence["summary"]["error"] == 1 and evidence["summary"]["empty"] == 1
    assert one(evidence, "signins")["status"] == "collected"       # the others still ran


def test_a_table_over_its_limit_says_of_how_many_rows(server):
    found = one(evidence_of(server()), "first-two")
    assert found["status"] == "collected" and found["truncated"] is True
    assert found["rows"] == [["ana", 3], ["ben", 1]] and found["total_rows"] == 3
    assert found["note"] == "Only the first 2 rows are shown, of the 3 the query returned."
    whole = one(evidence_of(server()), "counted")
    assert whole["truncated"] is False and whole["total_rows"] == 3


def test_a_table_over_its_limit_and_from_part_of_the_events_says_both(server):
    found = one(evidence_of(server(3)), "first-one")
    assert found["status"] == "partial" and found["truncated"] is True
    assert found["rows"] == [["ana", 2]] and found["total_rows"] == 2
    assert "lower bound" in found["note"] and SCAN_NOTE in found["note"]
    assert found["note"].endswith(
        "Only the first 1 rows are shown, of the 2 the query returned from the part it read.")


# -- what is exported ---------------------------------------------------------------------------

def test_the_html_export_marks_a_partial_item_and_counts_it(server):
    page = render.page(evidence_of(server(3))).decode("utf-8")
    assert "4 partial" in page and "2 collected" in page and "1 with no rows" in page
    assert '<h4>Logging switched off<span class="state bad">Partial</span></h4>' in page
    assert '<h4>Sign-ins by user<span class="state bad">Partial</span></h4>' in page
    assert '<h4>Changes to access<span class="state bad">Partial</span></h4>' in page
    assert page.count('<p class="error">Partial: ') == 4
    assert "does not mean that nothing matches" in page and "scan limit is 3" in page
    # The rows that were read are shown, under the notice.
    assert page.index('<p class="error">Partial: ', page.index("Sign-ins by user")) \
        < page.index("<td>ana</td>", page.index("Sign-ins by user"))
    head = page[page.index("<table>"):page.index("</thead>")]
    assert "<th>partial</th>" in head.replace(' class="num"', "")
    whole = render.page(evidence_of(server())).decode("utf-8")
    assert "0 partial" in whole and "Partial:" not in whole
    assert '<span class="state">Collected</span>' in whole


def test_the_json_export_carries_the_state_and_what_the_query_said(server):
    evidence = json.loads(render.to_json(evidence_of(server(3))).decode("utf-8"))
    assert evidence["summary"]["partial"] == 4
    found = one(evidence, "logging-off")
    assert found["status"] == "partial" and found["rows"] == [] and found["total_rows"] == 0
    assert found["meta"]["partial"] is True and found["meta"]["matched"] == 7
    assert found["meta"]["scanned"] == 3


def test_the_tables_for_csv_say_partial_in_the_index(server):
    tables = render.tables(evidence_of(server(3)))
    title, columns, index = tables[0]
    assert columns == ["control", "control_title", "evidence", "evidence_title", "type", "state",
                       "rows", "sources", "note"]
    by_item = {row[2]: row for row in index}
    assert by_item["logging-off"][5] == "Partial" and by_item["logging-off"][6] == 0
    assert "does not mean that nothing matches" in by_item["logging-off"][8]
    assert by_item["signins"][5] == "Partial" and by_item["signins"][6] == 2
    assert by_item["nothing"][5] == "No rows" and by_item["counted"][5] == "Collected"
    # Each table of rows that is not the whole answer is followed by one that says so,
    # and a partial item without rows has that one alone.
    assert [name for name, _, _ in tables[1:]] == [
        "demo 1.1 logging-off incomplete",
        "demo 1.1 signins", "demo 1.1 signins incomplete",
        "demo 1.1 counted",
        "demo 1.1 first-two", "demo 1.1 first-two rows left out",
        "demo 1.1 first-one", "demo 1.1 first-one rows left out",
        "demo 1.1 first-one incomplete",
        "demo 1.1 access", "demo 1.1 access incomplete"]
    said = {name: (columns, rows) for name, columns, rows in tables[1:]}
    assert said["demo 1.1 first-two rows left out"] == (
        ["rows_kept", "rows_returned", "rows_left_out"], [[2, 3, 1]])
    assert said["demo 1.1 first-one rows left out"] == (
        ["rows_kept", "rows_returned_at_least", "rows_left_out_at_least"], [[1, 2, 1]])
    columns, ((code, reason),) = said["demo 1.1 logging-off incomplete"]
    assert columns == ["incomplete", "reason"] and code == "partial_result"
    assert "does not mean that nothing matches" in reason and SCAN_NOTE in reason


def test_the_service_export_and_the_evidence_route_answer_carry_it(server, tmp_path):
    app = server(3)
    (tmp_path / "pack.demo.yaml").write_text(PACK, encoding="utf-8")
    service = ComplianceService(app, str(tmp_path))
    evidence = service.evidence(system(app), "demo", {"start": "-30d", "end": "now"})
    assert one(evidence, "logging-off")["status"] == "partial"
    name, kind, data = service.export(evidence, "html")
    assert name.endswith(".html") and b'<span class="state bad">Partial</span>' in data
    assert json.loads(service.export(evidence, "json")[2].decode("utf-8"))["summary"][
        "partial"] == 4


# -- the same through a scheduled run of a report that holds the pack ------------------------

class Wire(object):
    """A transport that records what it was asked to send and sends nothing."""

    def __init__(self):
        self.requests = []

    def __call__(self, sent):
        self.requests.append(sent)
        return Sent(250 if sent.kind == "smtp" else 200, {}, b"")


def scheduled(app, folder, fmt):
    (folder / "pack.demo.yaml").write_text(PACK, encoding="utf-8")
    app.services["compliance"] = ComplianceService(app, str(folder))
    wire = Wire()
    reports = ReportService(app, transport=wire, runs=RunLog())
    app.services["reports"] = reports
    app.store.create("sinks", {"name": "mail", "type": "email", "config": {
        "smtp_host": "smtp.example.com", "from": "trailgrep@example.com",
        "to": ["security@example.com"], "username": "mailer", "password": "not-a-real-one"}})
    record = reports.create({"name": "Demo evidence", "schedule": "daily 08:00", "format": fmt,
                             "range": {"start": "-30d", "end": "now"},
                             "delivery": {"type": "email", "sink": "mail"},
                             "sections": [{"title": "Demo", "pack": "demo"}]})
    (run,) = reports.tick(NOW + 20 * 3600 + 30)       # the next day, 08:00:30
    files = {entry["name"]: entry["data"].decode("utf-8")
             for entry in reports.log.files(run["id"])}
    return reports, record, run, files, wire


@pytest.mark.parametrize("fmt", ["html", "csv", "json"])
def test_a_scheduled_report_of_the_pack_fails_and_its_kept_output_says_partial(
        server, tmp_path, fmt):
    reports, record, run, files, wire = scheduled(server(3), tmp_path, fmt)
    try:
        assert run["trigger"] == "schedule" and run["status"] == "failed"
        assert wire.requests == [] and run["delivery"] is None
        assert run["error"].startswith("Demo, 1.1, Logging switched off: Partial: ")
        assert "does not mean that nothing matches" in run["error"] and SCAN_NOTE in run["error"]
        assert run["error"].endswith("(and 3 more)") and run["errors"] == 4
        assert [part["id"] for part in run["incomplete"]] == [
            "sec_01.1.1.logging-off", "sec_01.1.1.signins", "sec_01.1.1.first-one",
            "sec_01.1.1.access"]
        assert all(part["code"] == "partial_result" for part in run["incomplete"])
        # The items over their limit are said as well, the partial one as a lower bound.
        assert [(part["id"], part["kept"], part["of"], part["at_least"])
                for part in run["cut"]] == [("sec_01.1.1.first-two", 2, 3, False),
                                            ("sec_01.1.1.first-one", 1, 2, True)]
        if fmt == "html":
            (page,) = files.values()
            assert '<h4>Logging switched off<span class="state bad">Partial</span></h4>' in page
            assert "4 parts of this report do not cover every matching event" in page
            assert "of this report could not be run" not in page
        elif fmt == "csv":
            index = list(csv.reader(io.StringIO(files["01-demo-evidence-index.csv"])))
            states = {row[2]: row[5] for row in index[1:]}
            assert states["logging-off"] == "Partial" and states["signins"] == "Partial"
            assert states["access"] == "Partial" and states["nothing"] == "No rows"
        else:
            (text,) = files.values()
            found = json.loads(text)
            assert found["errors"] == 4 and found["incomplete"] == 4
            assert found["sections"][0]["evidence"]["summary"]["partial"] == 4
    finally:
        reports.stop()


def test_the_same_report_over_every_event_is_delivered(server, tmp_path):
    reports, record, run, files, wire = scheduled(server(), tmp_path, "html")
    try:
        assert run["status"] == "delivered" and run["errors"] == 0 and run["incomplete"] == []
        assert len(wire.requests) == 1
        (page,) = files.values()
        assert "Partial:" not in page and "0 partial" in page
    finally:
        reports.stop()
