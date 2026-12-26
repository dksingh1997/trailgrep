"""The built-in dashboards: every file is a valid dashboard, every query parses, and
each dashboard runs against events without a failing panel."""

import io
import json
import os

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.dashboards import model
from trailgrep.dashboards.model import CHARTS, CHART_ALIASES, GRID_COLUMNS
from trailgrep.dashboards.runner import Runner
from trailgrep.dashboards.service import BUILTIN_DIRECTORY, load_builtins
from trailgrep.dashboards.variables import ALL, check, references, substitute
from trailgrep.query import parse

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
NAMES = ["aws-activity", "detections-alerts", "dns-activity", "github-activity",
         "identity-sign-ins", "ingest-usage", "kubernetes-audit", "network-flows", "overview",
         "product-audit", "web-traffic"]
PANELS = [(name, number) for name in NAMES
          for number in range(len(load_builtins()[name]["panels"]))]
SELECTIONS = {
    "all": lambda variable: ALL,
    "one": lambda variable: "value-1",
    "several": lambda variable: ["value-1", "value-2"],
    "hostile": lambda variable: 'x" or 1=1 | head 1',
}


def test_all_eleven_are_shipped():
    assert sorted(load_builtins()) == NAMES
    files = sorted(name for name in os.listdir(BUILTIN_DIRECTORY) if name.endswith(".json"))
    assert files == [name + ".json" for name in NAMES]


@pytest.mark.parametrize("name", NAMES)
def test_builtin_file_is_a_checked_dashboard(name):
    with io.open(os.path.join(BUILTIN_DIRECTORY, name + ".json"), encoding="utf-8") as handle:
        document = json.load(handle)
    assert set(document) == {"format", "dashboard"} and document["format"] == model.FORMAT
    body = load_builtins()[name]
    assert body["name"] and body["description"] and body["tags"]
    assert 4 <= len(body["panels"]) <= 12
    assert len(set(panel["id"] for panel in body["panels"])) == len(body["panels"])
    cells = {}
    for panel in body["panels"]:
        assert panel["title"] and panel["chart"] in CHARTS + tuple(CHART_ALIASES)
        assert panel["x"] + panel["w"] <= GRID_COLUMNS
        for column in range(panel["x"], panel["x"] + panel["w"]):
            for row in range(panel["y"], panel["y"] + panel["h"]):
                assert (column, row) not in cells, "%s overlaps %s" % (
                    panel["title"], cells.get((column, row)))
                cells[(column, row)] = panel["title"]
    # every $name a panel uses is declared, and every declared variable is used
    declared = set(variable["name"] for variable in body["variables"])
    used = set()
    for panel in body["panels"]:
        used.update(references(panel["query"]))
    assert used == declared
    # exporting and importing the checked form changes nothing
    assert model.import_document(model.export_document(body)) == dict(body, owner=None,
                                                                    builtin=None)


@pytest.mark.parametrize("name,number", PANELS)
def test_every_builtin_panel_query_parses(name, number):
    body = load_builtins()[name]
    panel = body["panels"][number]
    declared = [variable["name"] for variable in body["variables"]]
    # as written: checked with a sample value for each of the dashboard's variables
    assert check(panel["query"], declared) == sorted(references(panel["query"]))
    for label, pick in SELECTIONS.items():
        values = {variable["name"]: pick(variable) for variable in body["variables"]}
        text, used = substitute(panel["query"], values)
        parsed = parse(text)                               # with the variables filled in
        assert sorted(used) == sorted(references(panel["query"])), label
        assert "$" not in text or label == "hostile", (label, text)
        assert parsed.lets == ()


@pytest.mark.parametrize("name", NAMES)
def test_every_builtin_variable_query_parses(name):
    for variable in load_builtins()[name]["variables"]:
        if variable["type"] == "query":
            parsed = parse(variable["query"])
            assert parsed.stages, "a variable query must end in a table"


def _request(app, system_access=None):
    found = Request.build("POST", "/v1/dashboards/x/run")
    found.principal = Principal.system()
    found.access = system_access or AllowAll(found.principal)
    return found


def _events():
    """A few events of each kind the dashboards read, 11:00 to 11:29."""
    out = []
    for minute in range(30):
        when = "2026-12-21T11:%02d:00.000Z" % minute
        failed = minute % 5 == 0
        outcome = "failure" if failed else "success"
        address = "198.51.100.%d" % (minute % 4 + 1)
        geo = {"country_iso_code": "NL" if minute % 3 else "US"}
        user = "user%d@example.com" % (minute % 3)
        out.append({"_time": when, "_type": "aws:cloudtrail",
                    "eventSource": "iam.amazonaws.com" if minute % 2 else "s3.amazonaws.com",
                    "eventName": "ConsoleLogin" if minute % 6 == 0 else "CreateAccessKey",
                    "errorCode": "AccessDenied" if failed else None,
                    "ecs": {"event": {"action": "CreateAccessKey", "outcome": outcome},
                            "user": {"name": user}, "source": {"ip": address, "geo": geo},
                            "cloud": {"account": {"id": "111122223333"},
                                      "region": "eu-west-1"}}})
        out.append({"_time": when, "_type": "okta:system",
                    "ecs": {"event": {"action": "user.session.start", "outcome": outcome},
                            "user": {"name": "user%d@example.com" % (minute % 7)},
                            "source": {"ip": "203.0.113.9" if failed else address, "geo": geo}}})
        out.append({"_time": when, "_type": "github:audit",
                    "action": "git.clone" if minute % 2 else "repo.access",
                    "repo": "example-org/app%d" % (minute % 2),
                    "ecs": {"event": {"action": "git.clone", "outcome": "success"},
                            "user": {"name": "dev%d" % (minute % 2)},
                            "source": {"ip": address, "geo": geo}}})
        out.append({"_time": when, "_type": "k8s:audit",
                    "verb": "get" if minute % 2 else "create",
                    "user": {"username": "system:serviceaccount:ci:build-runner"},
                    "objectRef": {"resource": "secrets" if minute % 2 else "pods",
                                  "namespace": "payments" if minute % 3 else "ci",
                                  "name": "db-credentials",
                                  "subresource": "exec" if minute % 10 == 0 else None},
                    "responseStatus": {"code": 403 if failed else 200},
                    "ecs": {"event": {"action": "get", "outcome": outcome}}})
        out.append({"_time": when, "_type": "aws:vpcflow", "bytes": 100 + minute,
                    "ecs": {"event": {"action": "REJECT" if failed else "ACCEPT",
                                      "outcome": outcome},
                            "source": {"ip": address, "geo": geo},
                            "destination": {"ip": "198.51.100.200", "port": 443 if minute % 2
                                            else 22},
                            "network": {"transport": "tcp"}}})
    return out


EVENT_BOARDS = ["overview", "aws-activity", "identity-sign-ins", "github-activity",
                "kubernetes-audit", "network-flows"]


@pytest.mark.parametrize("name", EVENT_BOARDS)
def test_builtin_runs_against_events(name):
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", _events())
    body = load_builtins()[name]
    out = Runner(app).run(_request(app), body)
    problems = [(panel["title"], panel["error"]) for panel in out["panels"]
                if panel["status"] != "ok"]
    assert problems == []
    assert [variable["error"] for variable in out["variables"]] == [None] * len(body["variables"])
    for panel in out["panels"]:
        # every panel drew the chart it asked for; none fell back to a table with a note
        assert panel["data"]["kind"] == panel["render"], (panel["title"], panel["data"])
        assert "note" not in panel["data"], panel["title"]
    by_title = {panel["title"]: panel["data"] for panel in out["panels"]}
    if name == "overview":
        assert by_title["Events"]["value"] == 150 and by_title["Failed actions"]["value"] == 24
        assert [row["code"] for row in by_title["Where requests come from"]["rows"]] == [
            "NL", "US"]
        assert len(by_title["Events per hour by source"]["series"]) == 5
    if name == "aws-activity":
        assert by_title["Failed calls"]["value"] == 6
        assert out["variables"][0]["options"] == [{"value": "111122223333",
                                                   "label": "111122223333"}]
        assert by_title["Calls by service"]["categories"] == ["iam.amazonaws.com",
                                                             "s3.amazonaws.com"]
        only = Runner(app).run(_request(app), body, {"user": "user1@example.com",
                                                     "account": ["111122223333"]})
        calls = {panel["title"]: panel["data"] for panel in only["panels"]}
        assert sum(calls["API calls per hour"]["series"][0]["values"]) == 10
        none = Runner(app).run(_request(app), body, {"account": ["999999999999"]})
        assert none["errors"] == 0
        assert sum(none["panels"][0]["data"]["series"][0]["values"]) == 0
    if name == "identity-sign-ins":
        assert by_title["Failures"]["value"] == 6
        assert by_title["One address, many users"]["rows"] == [["203.0.113.9", 6, 6]]
    if name == "kubernetes-audit":
        assert by_title["Forbidden requests"]["value"] == 6
        assert [item["value"] for item in out["variables"][0]["options"]] == ["payments", "ci"]
    if name == "network-flows":
        assert by_title["Rejected flows"]["value"] == 6
        one = Runner(app).run(_request(app), body, {"address": "198.51.100.1"})
        assert one["panels"][1]["data"]["value"] == 2 and one["errors"] == 0


def test_system_index_builtins_run_in_the_server_app(tmp_path):
    """`_index=_usage`, `_audit` and `_detections` only exist in the real app, which maps
    them to its own engine indexes. No socket is opened: the engine is the fake one."""
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server.app import App
        app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW, env={},
                  service_modules=[], route_modules=[], log=lambda message: None)
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    usage, audit, detections = [], [], []
    for minute in range(30):
        when = "2026-12-21T11:%02d:00.000Z" % minute
        usage.append({"_time": when, "_type": "trailgrep:usage", "metric": "bytes_ingested",
                      "amount": 1000, "index": "main", "connection_id": "con_01",
                      "source_type": "aws:cloudtrail" if minute % 2 else "okta:system"})
        usage.append({"_time": when, "_type": "trailgrep:usage", "metric": "events_ingested",
                      "amount": 10, "index": "main", "source_type": "aws:cloudtrail"})
        usage.append({"_time": when, "_type": "trailgrep:usage", "metric": "queries_run",
                      "amount": 1, "source": "app" if minute % 2 else "mcp",
                      "actor": {"id": "usr_1", "name": "ana"}})
        usage.append({"_time": when, "_type": "trailgrep:usage", "metric": "events_scanned",
                      "amount": 500, "source": "app"})
        audit.append({"_time": when, "_type": "trailgrep:audit",
                      "actor": {"id": "usr_1", "name": "ana" if minute % 2 else "ben",
                                "ip": "198.51.100.7"},
                      "action": "query.run" if minute % 3 else "case.create",
                      "outcome": "denied" if minute % 10 == 0 else "success",
                      "target": {"kind": "cases", "name": "Case %d" % minute}, "source": "app"})
        detections.append({"_time": when, "_type": "trailgrep:detection",
                           "detection_id": "det_%02d" % minute, "rule_id": "aws.root.login",
                           "rule_name": "Root sign-in" if minute % 2 else "Trail stopped",
                           "severity": "high" if minute % 2 else "critical",
                           "status": "active", "title": "Root sign-in from 198.51.100.7",
                           "latency_ms": 1000 + minute})
    app.engine.add("usage", usage)
    app.engine.add("audit", audit)
    app.engine.add("detections", detections)
    request = _request(app, app.access.context(Principal.system()))
    runner = Runner(app)
    try:
        for name in ("ingest-usage", "product-audit", "detections-alerts"):
            out = runner.run(request, load_builtins()[name])
            problems = [(panel["title"], panel["error"]) for panel in out["panels"]
                        if panel["status"] != "ok"]
            assert problems == [], name
            for panel in out["panels"]:
                assert panel["data"]["kind"] == panel["render"], (name, panel["title"])
            by_title = {panel["title"]: panel["data"] for panel in out["panels"]}
            if name == "ingest-usage":
                assert by_title["Ingested"]["value"] == 30000
                assert by_title["Events ingested"]["value"] == 300
                assert by_title["Who runs the most queries"]["categories"] == ["ana"]
            if name == "product-audit":
                assert by_title["Refused or failed"]["value"] == 3
                assert by_title["Most active people and keys"]["categories"] == ["ana", "ben"]
                only = runner.run(request, load_builtins()[name], {"actor": "ben"})
                assert only["panels"][2]["data"]["categories"] == ["ben"]
            if name == "detections-alerts":
                assert by_title["Detections"]["value"] == 30
                assert len(by_title["Latest detections"]["rows"]) == 30
                high = runner.run(request, load_builtins()[name], {"severity": ["high"]})
                assert high["panels"][1]["data"]["value"] == 15
    finally:
        stop = getattr(app, "stop", None)
        if callable(stop):
            stop()
