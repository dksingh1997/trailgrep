"""Building evidence: log queries, platform evidence, permissions, honest states."""

import json
import re

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.compliance import packs, render
from trailgrep.compliance.evidence import STATEMENT, build
from trailgrep.compliance.service import ComplianceService
from test_compliance_packs import FOLDER, SHIPPED, VERDICTS

NOW = 1797854400.0            # 2026-12-21T12:00:00Z
START, END = int(NOW) - 30 * 86400, int(NOW)


def make():
    app = FakeApp(now=lambda: NOW)
    rows = []
    for minute in range(6):
        rows.append({"_time": "2026-12-20T10:%02d:00.000Z" % minute, "_type": "aws:cloudtrail",
                     "ecs": {"event": {"action": "ConsoleLogin",
                                       "outcome": "failure" if minute < 2 else "success",
                                       "provider": "signin.amazonaws.com"},
                             "user": {"name": "ana" if minute % 2 else "root"},
                             "source": {"ip": "198.51.100.%d" % (minute + 1)},
                             "cloud": {"provider": "aws", "account": {"id": "111122223333"}}}})
    rows.append({"_time": "2026-12-19T09:00:00.000Z", "_type": "aws:cloudtrail",
                 "ecs": {"event": {"action": "StopLogging", "outcome": "success",
                                   "provider": "cloudtrail.amazonaws.com"},
                         "user": {"name": "ben"}, "resource": {"name": "main-trail"},
                         "source": {"ip": "203.0.113.9"},
                         "cloud": {"provider": "aws", "account": {"id": "111122223333"},
                                   "region": "us-east-1"}}})
    rows.append({"_time": "2026-12-18T09:00:00.000Z", "_type": "okta:system",
                 "ecs": {"event": {"action": "user.mfa.factor.deactivate", "outcome": "success"},
                         "user": {"name": "admin@example.com", "target": {"name": "ana"}},
                         "source": {"ip": "203.0.113.10"}}})
    rows.append({"_time": "2026-12-18T09:05:00.000Z", "_type": "aws:cloudtrail",
                 "ecs": {"event": {"action": "AttachUserPolicy", "outcome": "success",
                                   "provider": "iam.amazonaws.com"},
                         "user": {"name": "ben", "target": {"name": "ana"}},
                         "cloud": {"provider": "aws"}}})
    rows.append({"_time": "2026-10-01T09:00:00.000Z", "_type": "aws:cloudtrail",   # too old
                 "ecs": {"event": {"action": "DeleteTrail", "outcome": "success",
                                   "provider": "cloudtrail.amazonaws.com"},
                         "user": {"name": "old"}}})
    app.engine.add("main", rows)
    store = app.store
    store.create("indexes", {"name": "main", "retention_days": 400})
    store.create("indexes", {"name": "archive", "legal_hold": True})
    app.auth.create_user("ana", roles=["analyst"])
    app.auth.create_user("rita", roles=["reader"], active=False)
    store.create("roles", {"name": "auditor", "permissions": ["audit:read", "dashboards:read"],
                           "indexes": ["main"]})
    for ident, status, tags in (
            ("aws.cloudtrail.logging-stopped", "active", ["attack.defense-evasion",
                                                          "attack.t1562.008", "audit-tampering"]),
            ("aws.signin.root-console-login", "active", ["attack.initial-access",
                                                         "attack.t1078.004"]),
            ("aws.cloudtrail.trail-deleted", "paused", ["attack.t1562.008"]),
            ("okta.session.new-country", "staging", ["attack.initial-access"]),
            ("local.unrelated", "active", ["housekeeping"])):
        store.create("rules", {"id": ident, "name": "Rule %s" % ident, "severity": "high",
                               "status": status, "tags": tags, "query": "* | count"})
    clock, store.clock = store.clock, lambda: NOW - 200 * 86400   # older than the period
    connection = store.create("connections", {"name": "prod-cloudtrail", "method": "s3",
                                              "source_type": "aws:cloudtrail"})
    store.clock = clock
    alert = {"detection_id": "sys-1", "rule_id": "system.source.quiet", "severity": "medium",
             "status": "closed", "title": "prod-cloudtrail: no events for 3 hours",
             "group": {"connection_id": connection.id}, "tags": ["system", "system.source"],
             "created_at": "2026-12-10T00:00:00.000Z", "time": "2026-12-10T00:00:00.000Z",
             "closed_at": "2026-12-10T06:00:00.000Z", "notes": []}
    store.create("alerts", alert)
    store.create("alerts", dict(alert, detection_id="sys-2", status="open", closed_at=None,
                                rule_id="system.source.auth-failed",
                                created_at="2026-12-21T00:00:00.000Z",
                                time="2026-12-21T00:00:00.000Z"))
    store.create("alerts", dict(alert, detection_id="sys-0", closed_at="2026-09-02T00:00:00.000Z",
                                created_at="2026-09-01T00:00:00.000Z",
                                time="2026-09-01T00:00:00.000Z"))            # before the period
    for number, (severity, closed) in enumerate((("high", 4), ("high", 8), ("high", None),
                                                 ("low", 1))):
        store.create("alerts", {
            "detection_id": "d-%d" % number, "rule_id": "aws.signin.root-console-login",
            "severity": severity, "status": "closed" if closed else "open", "title": "Alert",
            "created_at": "2026-12-15T00:00:00.000Z", "time": "2026-12-15T00:00:00.000Z",
            "closed_at": "2026-12-15T%02d:00:00.000Z" % closed if closed else None,
            "notes": []})
    store.create("cases", {"title": "Root sign-in from a new address", "severity": "high",
                           "status": "resolved", "owner": "ana", "alerts": ["alr_1"],
                           "opened_at": "2026-12-15T01:00:00Z",
                           "resolved_at": "2026-12-15T05:30:00Z"})
    return app


def request(app, principal=None, access=None):
    principal = principal or Principal.system()
    found = Request.build("GET", "/v1/compliance/packs/soc2/evidence", principal=principal)
    found.access = access or (AllowAll(principal) if principal.kind == "system"
                              else app.access.context(principal))
    return found


def item(evidence, control_id, item_id):
    for control in evidence["controls"]:
        if control["id"] == control_id:
            for found in control["items"]:
                if found["id"] == item_id:
                    return found
    raise AssertionError("no %s in %s" % (item_id, control_id))


@pytest.fixture
def soc2():
    app = make()
    return app, build(app, request(app), packs.get_pack("soc2", FOLDER), START, END)


def test_the_evidence_has_the_pack_the_period_and_the_statement(soc2):
    _, evidence = soc2
    assert evidence["pack"]["id"] == "soc2" and evidence["collected_by"] == "system"
    assert evidence["period"] == {"start": "2026-11-21T12:00:00Z", "end": "2026-12-21T12:00:00Z"}
    assert evidence["generated_at"] == "2026-12-21T12:00:00Z"
    assert evidence["statement"] == STATEMENT.format(framework=evidence["pack"]["framework"])
    assert "not a statement that your organization meets any control" in evidence["statement"]
    assert [control["id"] for control in evidence["controls"]][:3] == ["CC6.1", "CC6.2", "CC6.3"]
    summary = evidence["summary"]
    assert summary["controls"] == 10 and summary["items"] == 37
    assert summary["collected"] + summary["empty"] + summary["not_collected"] \
        + summary["error"] == 37 and summary["partial"] == 0
    assert set(evidence["controls"][0]["items"][0]) == {
        "id", "title", "type", "why", "query", "source", "status", "note", "columns", "rows",
        "truncated", "total_rows", "meta", "coverage", "sources"}
    assert set(summary) == {"controls", "items", "collected", "empty", "partial",
                            "not_collected", "error", "no_source"}
    for name in ("compliant", "score", "passed", "result", "verdict"):
        assert name not in evidence and name not in evidence["controls"][0]


def test_log_queries_return_what_the_logs_hold_for_the_period(soc2):
    _, evidence = soc2
    signins = item(evidence, "CC6.1", "admin-console-signins")
    assert signins["status"] == "collected"
    assert signins["columns"] == ["ecs.user.name", "ecs.event.outcome", "sign_ins",
                                  "source_addresses", "last_seen"]
    assert sorted(row[:3] for row in signins["rows"]) == [
        ["ana", "failure", 1], ["ana", "success", 2], ["root", "failure", 1],
        ["root", "success", 2]]
    root = item(evidence, "CC6.1", "root-account-use")
    assert root["status"] == "collected" and sum(row[4] for row in root["rows"]) == 3
    mfa = item(evidence, "CC6.1", "mfa-changes")
    assert [row[2:5] for row in mfa["rows"]] == [
        ["user.mfa.factor.deactivate", "admin@example.com", "ana"]]
    grants = item(evidence, "CC6.3", "privilege-grants")
    assert [row[2:5] for row in grants["rows"]] == [["AttachUserPolicy", "ben", "ana"]]
    off = item(evidence, "CC7.1", "logging-switched-off")
    assert [row[2] for row in off["rows"]] == ["StopLogging"]      # the October one is outside
    nothing = item(evidence, "CC6.2", "accounts-created")
    assert nothing["status"] == "empty" and nothing["rows"] == []
    assert nothing["coverage"] == "partly_connected"
    assert nothing["note"] == (
        "Connected, no matching events. AWS CloudTrail is connected (1 connection). No "
        "matching events were found for the period in the logs this account may read. Not "
        "connected: Okta System Log, Microsoft Entra ID audit logs, Google Workspace "
        "activity and GitHub audit log; activity there would not appear here.")


def test_platform_evidence_comes_from_the_product_itself(soc2):
    _, evidence = soc2
    retention = item(evidence, "CC7.2", "retention")
    assert retention["status"] == "collected"
    assert [row[:3] for row in retention["rows"]] == [
        ["archive", "not set (kept until deleted)", "yes"], ["main", 400, "no"]]
    assert "not a measurement" in retention["note"]
    roles = item(evidence, "CC6.2", "role-assignments")
    assert [row[:4] for row in roles["rows"]] == [["ana", "human", "yes", "analyst"],
                                                  ["rita", "human", "no", "reader"]]
    definitions = item(evidence, "CC6.1", "role-definitions")
    by_name = {row[0]: row for row in definitions["rows"]}
    assert by_name["auditor"][1:5] == ["no", "audit:read, dashboards:read", "yes", "main"]
    assert by_name["admin"][1] == "yes" and by_name["reader"][3] == "no"
    health = item(evidence, "CC7.2", "source-health")
    assert health["rows"] == [
        ["prod-cloudtrail", "No events arrived", "2026-12-10T00:00:00Z",
         "2026-12-10T06:00:00Z", 6.0],
        ["prod-cloudtrail", "Credentials were rejected", "2026-12-21T00:00:00Z", "still open",
         12.0]]
    alerts = item(evidence, "CC7.3", "alert-handling")
    assert alerts["rows"] == [["high", 3, 2, 1, 6.0], ["low", 1, 1, 0, 1.0]]
    cases = item(evidence, "CC7.4", "case-handling")
    assert cases["rows"][0][1:5] == ["Root sign-in from a new address", "high", "resolved", "ana"]
    assert cases["rows"][0][7] == 4.5 and cases["rows"][0][8] == 1


def test_rule_coverage_lists_active_rules_by_tag_and_by_id(soc2):
    app, evidence = soc2
    coverage = item(evidence, "CC7.1", "rule-coverage")          # tags incl. audit-tampering
    assert [row[0] for row in coverage["rows"]] == ["aws.cloudtrail.logging-stopped"]
    assert coverage["rows"][0][3] == "attack.defense-evasion, audit-tampering"
    access = item(evidence, "CC6.1", "rule-coverage")
    assert [row[0] for row in access["rows"]] == ["aws.signin.root-console-login"]
    assert "1 more matching rule is paused or in staging and not counted" in access["note"]
    everything = item(evidence, "CC7.2", "rule-coverage")
    assert len(everything["rows"]) == 2 and "local.unrelated" not in str(everything["rows"])
    none = item(evidence, "CC6.8", "rule-coverage")
    assert none["status"] == "empty" and "No active rule matches" in none["note"]
    cis = build(app, request(app), packs.get_pack("cis-aws", FOLDER), START, END,
                controls=["4.5", "4.3"])
    assert [control["id"] for control in cis["controls"]] == ["4.3", "4.5"]
    assert item(cis, "4.3", "rule-coverage")["rows"][0][3] == "rule id"
    assert item(cis, "4.5", "rule-coverage")["rows"][0][0] == "aws.cloudtrail.logging-stopped"
    assert item(cis, "4.5", "trail-changes")["rows"][0][3] == "StopLogging"


def test_what_the_account_may_not_read_is_marked_not_filled_in():
    app = make()
    user = app.auth.create_user("dana", roles=["reader"])       # no users, audit, cases...
    dana = Principal("user", user_id=user.id, username="dana")
    evidence = build(app, request(app, dana), packs.get_pack("soc2", FOLDER), START, END)
    assert evidence["collected_by"] == "dana"
    roles = item(evidence, "CC6.2", "role-assignments")
    assert roles["status"] == "not_collected" and roles["rows"] == [] and roles["columns"] == []
    assert roles["note"] == ("Not collected: the account that built this report does not "
                             "hold the permission users:read.")
    assert item(evidence, "CC7.1", "rule-changes")["status"] == "not_collected"
    assert "audit:read" in item(evidence, "CC6.3", "access-changes")["note"]
    assert item(evidence, "CC7.2", "retention")["status"] == "collected"     # indexes:read
    assert item(evidence, "CC7.1", "rule-coverage")["status"] == "collected"  # rules:read
    assert evidence["summary"]["not_collected"] >= 5
    assert "analyst" not in json.dumps(evidence)        # nobody's role leaks through


def test_a_query_that_is_refused_or_fails_says_so_and_the_rest_still_runs():
    app = make()
    plain = app.query

    class Refused(Exception):
        status = 403
        message = "Your role does not include the index main."

    def query(req, text, **options):
        if "StopLogging" in text:
            raise Refused()
        if "ConsoleLogin" in text and "access_admin_app" in text:
            raise RuntimeError("engine fell over at 10.0.0.1")
        return plain(req, text, **options)
    app.query = query
    evidence = build(app, request(app), packs.get_pack("soc2", FOLDER), START, END)
    refused = item(evidence, "CC7.1", "logging-switched-off")
    assert refused["status"] == "not_collected"
    assert refused["note"] == "Not collected: Your role does not include the index main."
    broken = item(evidence, "CC6.1", "admin-console-signins")
    assert broken["status"] == "error"
    assert broken["note"] == "Could not be run (RuntimeError). The details are in the server log."
    assert "10.0.0.1" not in json.dumps(evidence)
    assert item(evidence, "CC6.1", "mfa-changes")["status"] == "collected"
    assert evidence["summary"]["error"] >= 1


def test_each_query_runs_once_as_the_caller_with_the_period():
    app = make()
    seen = []
    plain = app.query

    def query(req, text, **options):
        seen.append((req.principal.username, text, options["start"], options["end"],
                     options["source"]))
        return plain(req, text, **options)
    app.query = query
    build(app, request(app), packs.get_pack("iso27001", FOLDER), START, END)
    texts = [entry[1] for entry in seen]
    assert len(texts) == len(set(texts))               # shared items are not run twice
    assert {entry[0] for entry in seen} == {"system"}
    assert {(entry[2], entry[3], entry[4]) for entry in seen} == {(START, END, "compliance")}


def test_rows_beyond_the_limit_are_cut_and_the_report_says_so():
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", [
        {"_time": "2026-12-20T10:00:%02d.000Z" % (number % 60), "_type": "aws:cloudtrail",
         "ecs": {"event": {"action": "CreateUser", "outcome": "success"},
                 "user": {"name": "u%03d" % number, "target": {"name": "t%03d" % number}}}}
        for number in range(230)])
    evidence = build(app, request(app), packs.get_pack("soc2", FOLDER), START, END,
                     controls=["CC6.2"])
    created = item(evidence, "CC6.2", "accounts-created")
    assert created["status"] == "collected" and len(created["rows"]) == 200
    assert created["truncated"] is True and "Only the first 200 rows" in created["note"]


def test_the_same_evidence_renders_to_the_same_bytes(soc2):
    app, evidence = soc2
    again = build(app, request(app), packs.get_pack("soc2", FOLDER), START, END)
    assert render.to_json(evidence) == render.to_json(again)
    assert render.page(evidence) == render.page(again)
    assert json.loads(render.to_json(evidence).decode("utf-8")) == evidence


def test_the_html_is_self_contained_escaped_and_never_a_verdict(soc2):
    app, evidence = soc2
    page = render.page(evidence).decode("utf-8")
    assert page.startswith("<!DOCTYPE html>")
    for outside in ("<script", "<link", "<img", "src=", "@import", "url(", "http"):
        assert outside not in page
    assert "<h1>Evidence report: SOC 2, common criteria CC6 and CC7</h1>" in page
    assert page.index('class="statement"') < page.index("CC6.1")     # the statement is first
    assert "It is not an audit opinion, not a certification" in page
    assert "These counts describe the evidence, not whether a control is met." in page
    assert "Evidence to support an audit, not an audit result." in page
    assert '<span class="state">Collected</span>' in page
    assert '<span class="state">No rows</span>' in page
    words = re.sub(r"<style>.*?</style>", "", page, flags=re.S)
    words = words.replace(evidence["statement"].replace("&", "&amp;"), "")
    assert not VERDICTS.search(words), VERDICTS.search(words).group(0)
    app.engine.add("main", [{"_time": "2026-12-20T11:00:00.000Z",
                             "ecs": {"event": {"action": "CreateUser"},
                                     "user": {"name": "<img src=x onerror=alert(1)>"}}}])
    nasty = build(app, request(app), packs.get_pack("soc2", FOLDER), START, END)
    shown = render.page(nasty).decode("utf-8")
    assert "<img" not in shown and "&lt;img src=x onerror=alert(1)&gt;" in shown


def test_tables_give_an_index_and_one_table_per_item_with_rows(soc2):
    _, evidence = soc2
    found = render.tables(evidence)
    title, columns, rows = found[0]
    assert title == "soc2 evidence index"
    assert columns == ["control", "control_title", "evidence", "evidence_title", "type",
                       "state", "rows", "sources", "note"]
    assert {row[7] for row in rows} == {"", "connected", "partly_connected", "unspecified"}
    assert len(rows) == 37 and {row[5] for row in rows} <= {"Collected", "No rows",
                                                           "Not collected", "Could not be run"}
    names = [entry[0] for entry in found[1:]]
    assert "soc2 CC6.1 admin-console-signins" in names
    assert "soc2 CC6.2 accounts-created" not in names           # no rows, only in the index


def test_the_service_resolves_the_period_and_refuses_what_it_cannot_build():
    app = make()
    service = ComplianceService(app, FOLDER)
    assert [entry["id"] for entry in service.packs()] == [
        "cis-aws", "cis-kubernetes", "hipaa", "iso27001", "nist-800-53", "nist-csf", "pci-dss",
        "soc2"] == list(SHIPPED)
    assert service.pack("hipaa")["control_count"] == 3
    evidence = service.evidence(request(app), "hipaa", {"start": "-7d", "end": "now"})
    assert evidence["period"] == {"start": "2026-12-14T12:00:00Z", "end": "2026-12-21T12:00:00Z"}
    default = service.evidence(request(app), "hipaa")
    assert default["period"]["start"] == "2026-11-21T12:00:00Z"
    fixed = service.evidence(request(app), "hipaa", {"start": "2026-10-01T00:00:00Z",
                                                     "end": "2026-11-01T00:00:00Z"})
    assert fixed["generated_at"] == "2026-11-01T00:00:00Z"
    name, content_type, data = service.export(evidence, "html")
    assert name == "hipaa-evidence-2026-12-14-to-2026-12-21.html"
    assert content_type.startswith("text/html") and data.startswith(b"<!DOCTYPE html>")
    assert service.export(evidence, "json")[0].endswith(".json")
    for bad, status in (({"start": "-800d", "end": "now"}, 400),
                        ({"start": "now", "end": "now"}, 400)):
        with pytest.raises(Exception) as caught:
            service.evidence(request(app), "hipaa", bad)
        assert getattr(caught.value, "status", None) == status
    with pytest.raises(Exception) as caught:
        service.evidence(request(app), "soc2", None, ["CC9.9"])
    assert caught.value.status == 400 and "CC6.1" in str(caught.value)
    with pytest.raises(packs.UnknownPack):
        service.evidence(request(app), "soc3")
    with pytest.raises(Exception) as caught:
        service.export(evidence, "pdf")
    assert caught.value.status == 400


def test_alerts_and_cases_are_counted_as_the_data_scope_of_the_account_shows_them():
    app = make()
    app.store.create("roles", {
        "name": "okta-team", "indexes": ["okta"],
        "permissions": ["dashboards:read", "alerts:read", "cases:read", "query:run"]})
    user = app.auth.create_user("lena", roles=["okta-team"])
    lena = Principal("user", user_id=user.id, username="lena")
    seen = app.store.create("alerts", {
        "detection_id": "d-okta", "rule_id": "okta.session.new-country", "severity": "critical",
        "status": "open", "title": "Alert", "notes": [],
        "created_at": "2026-12-16T00:00:00.000Z", "time": "2026-12-16T00:00:00.000Z",
        "provenance": {"indexes": ["okta"], "title": [], "runbook": [], "fields": [],
                       "group": {}},
        "samples": [{"_index": "okta", "_time": "2026-12-16T00:00:00.000Z"}]})
    app.store.create("cases", {"title": "Okta session from a new country", "severity": "high",
                               "status": "open", "owner": "lena", "alerts": [seen.id],
                               "opened_at": "2026-12-16T01:00:00Z"})
    other = [record for record in app.store.list_all("alerts")
             if record.body["detection_id"] == "d-0"][0]
    app.store.create("cases", {"title": "Root sign-in, second look", "severity": "high",
                               "status": "open", "owner": "ana", "alerts": [other.id],
                               "opened_at": "2026-12-16T02:00:00Z"})
    evidence = build(app, request(app, lena), packs.get_pack("soc2", FOLDER), START, END)
    alerts = item(evidence, "CC7.3", "alert-handling")
    # The four alerts made from an index Lena does not read, and the alerts about sources,
    # are not counted for her; the case that links one of them is not listed. (The first
    # case links an alert that no longer exists, so it has nothing of the kind to hide.)
    assert alerts["rows"] == [["critical", 1, 0, 1, None]]
    assert "data scope" in alerts["note"]
    cases = item(evidence, "CC7.4", "case-handling")
    assert [row[1] for row in cases["rows"]] == ["Root sign-in from a new address",
                                                 "Okta session from a new country"]
    assert "data scope" in cases["note"]
    health = item(evidence, "CC7.2", "source-health")
    assert health["rows"] == [] and "data scope" in health["note"]
    # An account that is not limited gets every one of them, with no such note.
    full = build(app, request(app), packs.get_pack("soc2", FOLDER), START, END)
    assert item(full, "CC7.3", "alert-handling")["rows"][0] == ["critical", 1, 0, 1, None]
    assert len(item(full, "CC7.3", "alert-handling")["rows"]) == 3
    assert "data scope" not in item(full, "CC7.3", "alert-handling")["note"]
    assert len(item(full, "CC7.4", "case-handling")["rows"]) == 3
