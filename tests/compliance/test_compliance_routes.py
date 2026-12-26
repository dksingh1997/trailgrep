"""The compliance routes, a pack inside a scheduled report, and the audit trail items."""

import pytest

from trailgrep.api.router import Router
from trailgrep.api.routes import compliance as routes
from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.compliance.service import ComplianceService
from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import ReportService
from test_compliance_evidence import NOW, item, make, request
from test_compliance_packs import FOLDER, SHIPPED


@pytest.fixture
def site():
    app = make()
    router = Router()
    routes.register(router)
    app.services["compliance"] = ComplianceService(app, FOLDER)
    app.services["reports"] = reports = ReportService(app, transport=lambda sent: None,
                                                      runs=RunLog())
    yield app, router
    reports.stop()


def person(app, name, *roles):
    user = app.auth.create_user(name, roles=list(roles))
    return Principal("user", user_id=user.id, username=name)


def test_list_and_show_packs(site):
    app, router = site
    listed = call(app, router, "GET", "/v1/compliance/packs").json_body()
    assert [entry["id"] for entry in listed["items"]] == list(SHIPPED)
    assert listed["total"] == len(SHIPPED) == 8
    assert listed["next"] is None and listed["invalid"] == 0
    assert set(listed["items"][0]) == {"id", "status", "reason", "file", "title", "framework",
                                       "version", "summary", "controls", "evidence_items",
                                       "query_items", "platform_items"}
    assert {entry["status"] for entry in listed["items"]} == {"ok"}
    assert listed["items"][0]["file"] == "pack.cis-aws.yaml"
    shown = call(app, router, "GET", "/v1/compliance/packs/pci-dss").json_body()
    assert shown["framework"] == "PCI DSS 4.0" and shown["control_count"] == 14
    first = shown["controls"][0]
    assert set(first) == {"id", "title", "description", "rule_tags", "rule_ids", "evidence"}
    assert set(first["evidence"][0]) == {"id", "title", "type", "why", "query", "source",
                                         "sources", "needs"}
    needs = {entry["source"]: entry["needs"] for control in shown["controls"]
             for entry in control["evidence"] if entry["type"] == "platform"}
    assert needs["retention"] == "indexes:read" and needs["rule_changes"] == "audit:read"
    missing = call(app, router, "GET", "/v1/compliance/packs/soc3")
    assert missing.status == 404 and "The packs are:" in missing.json_body()["error"]["message"]


def test_the_list_and_every_pack_say_what_a_pack_is_not(site):
    """The page that lists packs and the page of one pack show this before any evidence
    is built. They get it from the server, in the words the evidence itself uses."""
    from trailgrep.compliance.evidence import LIST_STATEMENT, STATEMENT, pack_statement
    app, router = site
    same = ("not an audit opinion, not a certification, and not a statement that your "
            "organization meets any control. Whether a control is met is for your auditor "
            "to decide.")
    listed = call(app, router, "GET", "/v1/compliance/packs").json_body()
    assert listed["statement"] == LIST_STATEMENT
    assert listed["statement"].startswith("These packs collect evidence that can support an "
                                          "audit. They are " + same)
    for entry in listed["items"]:
        shown = call(app, router, "GET", "/v1/compliance/packs/%s" % entry["id"]).json_body()
        assert shown["statement"] == pack_statement(entry["framework"])
        assert shown["statement"].startswith(
            "This pack collects evidence that can support an audit against %s. It is %s"
            % (entry["framework"], same))
    # the evidence says the same thing about the report it is
    built = call(app, router, "GET", "/v1/compliance/packs/hipaa/evidence").json_body()
    assert same in built["statement"] and same in STATEMENT
    assert pack_statement(None).startswith(
        "This pack collects evidence that can support an audit. It is " + same)
    # no score and no verdict crept in with it
    for text in (listed["statement"], pack_statement("SOC 2")):
        assert "compliant" not in text.lower() and "%" not in text


def test_build_evidence_as_json_and_as_an_html_file(site):
    app, router = site
    built = call(app, router, "GET", "/v1/compliance/packs/soc2/evidence?start=-7d&end=now")
    assert built.status == 200
    evidence = built.json_body()
    assert evidence["period"] == {"start": "2026-12-14T12:00:00Z", "end": "2026-12-21T12:00:00Z"}
    assert evidence["summary"]["controls"] == 10 and "statement" in evidence
    some = call(app, router, "POST", "/v1/compliance/packs/soc2/evidence",
                {"range": {"start": "-30d", "end": "now"}, "controls": ["CC7.1", "CC6.1"]})
    assert [control["id"] for control in some.json_body()["controls"]] == ["CC6.1", "CC7.1"]
    comma = call(app, router, "GET", "/v1/compliance/packs/soc2/evidence?controls=CC7.2,CC7.3")
    assert [control["id"] for control in comma.json_body()["controls"]] == ["CC7.2", "CC7.3"]
    page = call(app, router, "GET", "/v1/compliance/packs/hipaa/evidence?format=html")
    assert page.status == 200 and page.content_type == "text/html; charset=utf-8"
    assert page.body.startswith(b"<!DOCTYPE html>") and b"not an audit opinion" in page.body
    headers = dict((name.lower(), value) for name, value in page.headers)
    assert headers["content-disposition"] == \
        'attachment; filename="hipaa-evidence-2026-11-21-to-2026-12-21.html"'
    assert headers["content-security-policy"].startswith("sandbox")
    for url, body in (("/v1/compliance/packs/soc2/evidence?format=pdf", None),
                      ("/v1/compliance/packs/soc2/evidence?start=yesterday", None),
                      ("/v1/compliance/packs/soc2/evidence?controls=CC9.9", None),
                      ("/v1/compliance/packs/soc2/evidence", {"verdict": True})):
        refused = call(app, router, "POST" if body else "GET", url, body)
        assert refused.status == 400, url
    assert call(app, router, "GET", "/v1/compliance/packs/soc3/evidence").status == 404


def test_who_may_do_what(site):
    app, router = site
    ingest = person(app, "ingrid", "ingest")
    reader = person(app, "rita2", "reader")
    for url in ("/v1/compliance/packs", "/v1/compliance/packs/soc2",
                "/v1/compliance/packs/soc2/evidence"):
        assert call(app, router, "GET", url, principal=ingest).status == 403, url
        assert call(app, router, "GET", url, principal=reader).status == 200, url
    assert call(app, router, "POST", "/v1/compliance/packs/soc2/install", {},
                principal=reader).status == 403
    built = call(app, router, "GET", "/v1/compliance/packs/soc2/evidence",
                 principal=reader).json_body()
    assert built["collected_by"] == "rita2"
    assert item(built, "CC6.2", "role-assignments")["status"] == "not_collected"
    assert item(built, "CC7.2", "retention")["status"] == "collected"


def test_install_creates_a_scheduled_report_owned_by_the_caller(site):
    app, router = site
    ana = person(app, "ana2", "analyst")
    made = call(app, router, "POST", "/v1/compliance/packs/iso27001/install",
                {"schedule": "monthly 1 07:30", "timezone": "Europe/Berlin"}, principal=ana)
    assert made.status == 201, made.json_body()
    report = made.json_body()
    assert dict(made.headers)["Location"] == "/v1/reports/%s" % report["id"]
    assert report["name"] == "ISO/IEC 27001:2022, Annex A access and logging controls evidence"
    assert report["schedule"] == "monthly 1 07:30" and report["timezone"] == "Europe/Berlin"
    assert report["owner"] == "ana2" and report["format"] == "html"
    assert report["sections"] == [{"id": "sec_01", "title": report["name"][:-9],
                                   "pack": "iso27001"}]
    assert "Not a statement of compliance" in report["description"]
    assert report["next_run_at"] == "2027-01-01T06:30:00Z"
    again = call(app, router, "POST", "/v1/compliance/packs/iso27001/install", {},
                 principal=ana)
    assert again.status == 409                              # the name is taken
    assert call(app, router, "POST", "/v1/compliance/packs/iso27001/install",
                {"sections": []}, principal=ana).status == 400
    assert call(app, router, "POST", "/v1/compliance/packs/soc3/install", {},
                principal=ana).status == 404
    del app.services["reports"]
    assert call(app, router, "POST", "/v1/compliance/packs/soc2/install", {},
                principal=ana).status == 503


def test_a_report_with_a_pack_section_holds_the_evidence_the_owner_may_read(site):
    app, router = site
    reports = app.services["reports"]
    ana = person(app, "ana3", "analyst")
    made = call(app, router, "POST", "/v1/compliance/packs/soc2/install", {"format": "html"},
                principal=ana).json_body()
    run = reports.run_now(request(app, ana), made["id"])
    assert run["status"] == "succeeded", run["error"]
    page = reports.download(made["id"], run["id"])[2].decode("utf-8")
    assert "not an audit opinion" in page and "Collected as ana3" in page
    assert "CC6.1" in page and "Sign-ins to administrative consoles" in page
    assert "does not hold the permission users:read" in page       # an analyst lacks it
    assert reports.download(made["id"], run["id"])[2] == reports.download(
        made["id"], reports.run_now(request(app, ana), made["id"])["id"])[2]
    other = call(app, router, "POST", "/v1/compliance/packs/hipaa/install", {"format": "csv"},
                 principal=ana).json_body()
    run = reports.run_now(request(app, ana), other["id"])
    names = [entry["name"] for entry in run["files"]]
    assert names[0] == "01-hipaa-evidence-index.csv" and len(names) > 3
    index = reports.download(other["id"], run["id"], names[0])[2].decode("utf-8")
    assert index.splitlines()[0] == \
        "control,control_title,evidence,evidence_title,type,state,rows,sources,note"
    data = call(app, router, "POST", "/v1/compliance/packs/pci-dss/install",
                {"format": "json"}, principal=ana).json_body()
    run = reports.run_now(request(app, ana), data["id"])
    assert '"statement": "This report collects evidence' in reports.download(
        data["id"], run["id"])[2].decode("utf-8")
    with pytest.raises(Exception) as caught:
        reports.create({"name": "Bad pack", "schedule": "daily 08:00",
                        "sections": [{"pack": "soc3"}]})
    assert "is not shipped" in str(caught.value)


def test_the_routes_work_without_a_registered_service(site):
    app, router = site
    del app.services["compliance"]
    assert call(app, router, "GET", "/v1/compliance/packs").json_body()["total"] == len(SHIPPED)


def test_the_audit_trail_items_read_the_audit_index_in_the_server_app(tmp_path):
    """`_index=_audit` only exists in the real app, which maps it to its own engine index
    and asks for `audit:read`. No socket is opened: the engine is the fake one."""
    # The real app, on purpose: when it cannot be built this test fails, it is not skipped.
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server.app import App
    app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW, env={},
              service_modules=[], route_modules=[], log=lambda message: None)
    try:
        app.engine.add("audit", [
            {"_time": "2026-12-20T09:00:00.000Z", "_type": "trailgrep:audit", "action": "rule.update",
             "actor": {"id": "usr_1", "name": "ana"}, "outcome": "success",
             "target": {"kind": "rules", "id": "aws.iam.root-account-used",
                        "name": "Root account used"}, "changed": ["severity", "query"]},
            {"_time": "2026-12-20T09:05:00.000Z", "_type": "trailgrep:audit",
             "action": "rule_exception.create", "actor": {"id": "usr_2", "name": "ben"},
             "outcome": "success", "target": {"kind": "rule_exceptions", "id": "exc_1"}},
            {"_time": "2026-12-20T09:10:00.000Z", "_type": "trailgrep:audit", "action": "role.update",
             "actor": {"id": "usr_1", "name": "ana"}, "outcome": "success",
             "target": {"kind": "roles", "name": "auditor"}, "changed": ["permissions"]},
            {"_time": "2026-12-20T09:15:00.000Z", "_type": "trailgrep:audit", "action": "query.run",
             "actor": {"id": "usr_1", "name": "ana"}, "outcome": "success"}])
        service = ComplianceService(app, FOLDER)
        system = request(app, access=app.access.context(Principal.system()))
        evidence = service.evidence(system, "soc2", None, ["CC7.1", "CC6.3"])
        rules = item(evidence, "CC7.1", "rule-changes")
        assert rules["status"] == "collected", rules["note"]
        assert rules["columns"] == ["_time", "actor.name", "action", "target.id", "target.name",
                                    "outcome", "changed"]
        assert [row[1:4] for row in rules["rows"]] == [
            ["ana", "rule.update", "aws.iam.root-account-used"],
            ["ben", "rule_exception.create", "exc_1"]]
        assert rules["rows"][0][6] == "severity, query"
        access = item(evidence, "CC6.3", "access-changes")
        assert [row[2] for row in access["rows"]] == ["role.update"]
        user = app.auth.create_user("carl", roles=["analyst"])     # no audit:read
        carl = Principal("user", user_id=user.id, username="carl")
        mine = service.evidence(request(app, carl), "soc2", None, ["CC7.1"])
        refused = item(mine, "CC7.1", "rule-changes")
        assert refused["status"] == "not_collected" and "audit:read" in refused["note"]
        assert "aws.iam.root-account-used" not in str(refused)
    finally:
        app.close()


# -- nothing a caller sends is dropped without a word ------------------------------------

EVIDENCE_QUERY = ["start", "end", "format", "controls"]
EVIDENCE_BODY = ["start", "end", "range", "format", "controls"]
INSTALL = ["name", "description", "schedule", "timezone", "range", "format", "delivery",
           "enabled"]


@pytest.mark.parametrize("method, path, body, named, accepted", [
    ("GET", "/v1/compliance/packs?framework=soc2", None, "framework", []),
    ("GET", "/v1/compliance/packs/soc2?expand=evidence", None, "expand", []),
    ("GET", "/v1/compliance/packs/soc2/evidence?from=-7d", None, "from", EVIDENCE_QUERY),
    ("GET", "/v1/compliance/packs/soc2/evidence?control=CC6.1", None, "control",
     EVIDENCE_QUERY),
    ("POST", "/v1/compliance/packs/soc2/evidence", {"period": "-7d"}, "period", EVIDENCE_BODY),
    ("POST", "/v1/compliance/packs/soc2/evidence?range=-7d", {}, "range", EVIDENCE_QUERY),
    ("POST", "/v1/compliance/packs/soc2/install?dry_run=true", {}, "dry_run", []),
    ("POST", "/v1/compliance/packs/soc2/install", {"cron": "0 6 1 * *"}, "cron", INSTALL),
])
def test_an_unknown_parameter_or_field_is_a_400_that_names_it(site, method, path, body,
                                                               named, accepted):
    app, router = site
    refused = call(app, router, method, path, body)
    assert refused.status == 400, refused.json_body()
    error = refused.json_body()["error"]
    assert error["field"] == named and error["accepted"] == accepted
    assert error["message"].startswith("%s is not a " % named)
    for name in accepted:
        assert name in error["message"]
    assert app.store.list_all("reports") == []


def test_an_option_given_twice_must_say_the_same_thing(site):
    app, router = site
    url = "/v1/compliance/packs/soc2/evidence"
    clash = call(app, router, "POST", url + "?format=html", {"format": "json"})
    assert clash.status == 400 and clash.json_body()["error"]["field"] == "format"
    assert "send it once" in clash.json_body()["error"]["message"]
    both = call(app, router, "POST", url, {"range": {"start": "-7d", "end": "now"},
                                           "start": "-30d"})
    assert both.status == 400 and both.json_body()["error"]["field"] == "range"
    same = call(app, router, "POST", url + "?controls=CC6.1,CC6.2",
                {"controls": ["CC6.1", "CC6.2"], "start": "-7d"})
    assert same.status == 200
    assert [control["id"] for control in same.json_body()["controls"]] == ["CC6.1", "CC6.2"]
    assert same.json_body()["period"]["start"] == "2026-12-14T12:00:00Z"
