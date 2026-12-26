"""Case and entity tools held to what the API routes show the same caller, on the real
server (`trailgrep.server.App`) with a real store, real API keys and the fake engine:

- `get_case` withholds a pinned saved query the caller may not see, as the case page does;
- a case with evidence outside the caller's data scope is not there for them;
- `search_entities` is the entity list of `GET /v1/entities`: counted by the engine over
  the whole range, never from a sample, and it says when a figure is an upper bound.

Nothing opens a socket.
"""

import json

import pytest

from trailgrep.api import Request
from trailgrep.cases.pins import HIDDEN_NOTE
from trailgrep.engine.fake import FakeEngine
from trailgrep.entities import KINDS
from trailgrep.mcp import http as mcp_http
from trailgrep.mcp.registry import all_tools
from trailgrep.mcp.server import PROTOCOL_VERSION
from trailgrep.mcp.testing import NOW, modern_meta, sample_events
from trailgrep.server import App

SECRET_QUERY = "employee=carol salary>100000"
ANALYST = ["agents:use", "query:run", "indexes:read", "alerts:read", "cases:read",
           "cases:write", "dashboards:read", "dashboards:write", "entities:read"]


def many_events():
    """The sample events, and 1,200 more of one user in one index: more than any sample
    a tool could have read."""
    events = dict(sample_events())
    busy = []
    for number in range(1200):
        busy.append({"_time": "2026-12-24T08:%02d:%02dZ" % (number // 60 % 60, number % 60),
                     "_type": "vpn", "ecs": {"user": {"name": "mallory"},
                                             "source": {"ip": "203.0.113.%d" % (number % 3)}}})
    events["vpn"] = busy
    return events


@pytest.fixture()
def app(tmp_path):
    engine = FakeEngine()
    for index, items in many_events().items():
        engine.add(index, items)
    made = App({"data_dir": str(tmp_path / "data")}, engine=engine, clock=lambda: NOW,
               auth_overrides={"password_iterations": 1000},
               env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"},
               log=lambda message: None)
    made.admin_key = key_for(made, ["admin"], "root-bot")
    yield made
    made.close()


def key_for(app, roles, username):
    user = app.auth.create_user(username, roles=roles, type="service")
    key, _ = app.auth.keys.create(user.id, "mcp test key", roles=roles)
    return key


def role_key(app, name, permissions, **scope):
    app.store.create("roles", dict({"name": name, "permissions": permissions,
                                    "indexes": ["*"]}, **scope))
    return key_for(app, [name], name + "-bot")


def api(app, key, method, path, body=None):
    return app.handle(Request.build(method, path, json_body=body,
                                    headers={"authorization": "Bearer " + key}))


def made(app, key, path, body):
    response = api(app, key, "POST", path, body)
    assert response.status == 201, response.json_body()
    return response.json_body()


def call(app, key, name, arguments=None):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}, "_meta": modern_meta()}}
    headers = {"content-type": "application/json", "mcp-protocol-version": PROTOCOL_VERSION,
               "accept": "application/json, text/event-stream", "mcp-method": "tools/call",
               "mcp-name": mcp_http.encode_header_value(name),
               "authorization": "Bearer " + key}
    response = app.handle(Request.build("POST", "/mcp", json_body=body, headers=headers))
    assert response.status == 200, response.json_body()
    result = response.json_body()["result"]
    return result["structuredContent"], result["isError"]


# -- pins of a case --------------------------------------------------------------------


def case_with_a_private_saved_query(app):
    """dana saves a private query and pins it, with a typed query, to a case. Returns
    `(dana's key, erin's key, case id)`; erin holds the same role and is not shown the
    saved query."""
    dana = role_key(app, "analyst-a", ANALYST)
    erin = role_key(app, "analyst-b", ANALYST)
    saved = made(app, dana, "/v1/saved-queries", {
        "name": "Payroll above the line", "query": SECRET_QUERY, "visibility": "private"})
    case = made(app, dana, "/v1/cases", {"title": "Odd payroll reads", "severity": "high"})
    made(app, dana, "/v1/cases/%s/pins" % case["id"], {"saved_query_id": saved["id"],
                                                         "note": "the query that found it"})
    made(app, dana, "/v1/cases/%s/pins" % case["id"], {
        "kind": "query", "query": "eventName=ConsoleLogin", "title": "Sign-ins"})
    return dana, erin, case["id"]


def test_get_case_hides_a_pinned_saved_query_the_caller_may_not_see(app):
    dana, erin, case_id = case_with_a_private_saved_query(app)
    # The control: the owner of the saved query sees its name and text.
    own, failed = call(app, dana, "get_case", {"id": case_id})
    assert not failed, own
    assert {"title": "Payroll above the line", "query": SECRET_QUERY,
            "note": "the query that found it"} in own["pinned_queries"]

    out, failed = call(app, erin, "get_case", {"id": case_id})
    assert not failed, out
    text = json.dumps(out)
    assert SECRET_QUERY not in text and "Payroll above the line" not in text
    assert "the query that found it" not in text, "the note of a hidden pin is hidden too"
    hidden = [pin for pin in out["pinned_queries"] if pin.get("hidden")]
    assert len(hidden) == 1
    assert sorted(hidden[0]) == ["at", "hidden", "hidden_note", "id", "kind", "pinned_by"]
    assert hidden[0]["kind"] == "saved_query" and hidden[0]["hidden_note"] == HIDDEN_NOTE
    # A query that was typed into the case is a note: `cases:read` grants it.
    assert {"title": "Sign-ins", "query": "eventName=ConsoleLogin"} in out["pinned_queries"]

    # The tool says of the pin exactly what the case page says to the same caller.
    page = api(app, erin, "GET", "/v1/cases/%s" % case_id).json_body()
    on_page = [pin for pin in page["pins"] if pin.get("hidden")]
    assert len(on_page) == 1
    assert hidden[0] == {key: on_page[0][key] for key in hidden[0]}
    assert SECRET_QUERY not in json.dumps(page)


def test_get_case_hides_the_pin_of_a_saved_query_that_was_deleted(app):
    dana, _erin, case_id = case_with_a_private_saved_query(app)
    saved = api(app, dana, "GET", "/v1/saved-queries").json_body()["items"][0]["id"]
    assert api(app, dana, "DELETE", "/v1/saved-queries/%s" % saved).status in (200, 204)
    out, failed = call(app, dana, "get_case", {"id": case_id})
    assert not failed, out
    assert SECRET_QUERY not in json.dumps(out)
    assert [pin["kind"] for pin in out["pinned_queries"] if pin.get("hidden")] == ["saved_query"]


def test_get_case_hides_the_saved_query_from_a_role_that_reads_no_saved_queries(app):
    dana, erin, case_id = case_with_a_private_saved_query(app)
    saved = api(app, dana, "GET", "/v1/saved-queries").json_body()["items"][0]
    shared = api(app, dana, "PUT", "/v1/saved-queries/%s" % saved["id"], {
        "name": saved["name"], "query": saved["query"], "visibility": "workspace"})
    assert shared.status == 200, shared.json_body()
    # Shared with the workspace, it is shown to someone who reads saved queries ...
    seen, failed = call(app, erin, "get_case", {"id": case_id})
    assert not failed and SECRET_QUERY in json.dumps(seen["pinned_queries"])
    # ... and still not to a role that reads cases but no saved queries.
    reader = role_key(app, "case-reader", ["agents:use", "cases:read"])
    out, failed = call(app, reader, "get_case", {"id": case_id})
    assert not failed, out
    assert SECRET_QUERY not in json.dumps(out)
    assert [pin["kind"] for pin in out["pinned_queries"] if pin.get("hidden")] == ["saved_query"]


# -- a case outside the caller's data scope ------------------------------------------------


def test_a_case_with_evidence_outside_the_data_scope_is_not_there(app):
    payroll = dict(sample_events()["hr"][0], _index="hr")
    alert = app.store.create("alerts", {
        "rule_id": "r1", "severity": "high", "status": "open", "title": "Payroll read",
        "samples": [payroll]}).id
    secret = made(app, app.admin_key, "/v1/cases", {
        "title": "Who read carol's payroll record", "severity": "high", "alerts": [alert]})
    plain = made(app, app.admin_key, "/v1/cases", {"title": "A noisy rule", "severity": "low"})
    limited = role_key(app, "no-hr", ["agents:use", "cases:read", "cases:write", "query:run"],
                       indexes=["cloudtrail", "okta"])

    assert api(app, limited, "GET", "/v1/cases/%s" % secret["id"]).status == 404
    listed, failed = call(app, limited, "list_cases")
    assert not failed, listed
    assert [item["id"] for item in listed["cases"]] == [plain["id"]]
    assert "payroll" not in json.dumps(listed)
    gone, failed = call(app, limited, "get_case", {"id": secret["id"]})
    assert failed and gone["code"] == "not_found"
    assert "payroll" not in json.dumps(gone)
    note, failed = call(app, limited, "add_case_note", {"case_id": secret["id"],
                                                        "text": "written blind"})
    assert failed and note["code"] == "not_found"
    assert api(app, app.admin_key, "GET", "/v1/cases/%s" % secret["id"]).json_body()[
        "notes"] == []
    # The case without such evidence is theirs to read and to write on.
    seen, failed = call(app, limited, "get_case", {"id": plain["id"]})
    assert not failed and seen["title"] == "A noisy rule"
    # The control: a caller whose scope is not limited sees both.
    both, _ = call(app, app.admin_key, "list_cases")
    assert sorted(item["id"] for item in both["cases"]) == sorted([secret["id"], plain["id"]])


# -- the entity list -------------------------------------------------------------------


def entity(out, name):
    return [row for row in out["entities"] if row["entity"] == name][0]


def test_search_entities_counts_every_event_of_the_range_not_a_sample(app):
    out, failed = call(app, app.admin_key, "search_entities", {"q": "mallory"})
    assert not failed, out
    found = entity(out, "user:mallory")
    assert found["events"] == 1200 and found["events_exact"] is True
    assert found["events_7d"] == 1200
    assert found["first_seen"] == "2026-12-24T08:00:00Z"
    assert found["last_seen"] == "2026-12-24T08:19:59Z"
    assert found["source_types"] == ["vpn"]
    assert out["partial"] is False and "capped" not in out and "sampled_events" not in out
    assert "upper_bound" not in out
    assert out["range"] == {"start": "2026-12-17T10:00:00Z", "end": "2026-12-24T10:00:00Z"}


def test_search_entities_is_the_entity_list_of_the_api(app):
    key = role_key(app, "analyst-a", ANALYST)
    for arguments, query in [
            ({"q": "ali"}, "q=ali&limit=20"),
            ({"q": "198.51.100", "kind": "ip", "limit": 3}, "q=198.51.100&kind=ip&limit=3"),
            ({"q": "203.0.113", "sort": "alerts"}, "q=203.0.113&sort=alerts&limit=20")]:
        out, failed = call(app, key, "search_entities", arguments)
        assert not failed, out
        page = api(app, key, "GET", "/v1/entities?start=%d&end=%d&%s"
                   % (NOW - 7 * 86400, NOW, query)).json_body()
        assert page["items"], query
        assert [row["entity"] for row in out["entities"]] == \
            ["%s:%s" % (item["kind"], item["value"]) for item in page["items"]]
        for row, item in zip(out["entities"], page["items"]):
            assert row["events"] == item["events"]
            assert row["events_exact"] == item["events_exact"]
            assert row["events_7d"] == item["events_7d"]
            assert row["alerts_7d"] == item["alerts_7d"]
            assert row["first_seen"] == item["first_seen_at"]
            assert row["last_seen"] == item["last_seen_at"]
        assert out["total"] == page["total"] and out["partial"] == page["partial"]
        assert out["sort"] == page["sort"] and out["range"] == page["window"]
        assert out.get("next") == page["next"]


def test_search_entities_pages_with_the_cursor(app):
    first, failed = call(app, app.admin_key, "search_entities",
                         {"q": "198.51.100", "kind": "ip", "limit": 2})
    assert not failed and len(first["entities"]) == 2
    assert first["next"] and "cursor" in first["more"]
    second, failed = call(app, app.admin_key, "search_entities",
                          {"q": "198.51.100", "kind": "ip", "limit": 2,
                           "cursor": first["next"]})
    assert not failed and second["entities"]
    assert not {row["entity"] for row in first["entities"]} \
        & {row["entity"] for row in second["entities"]}
    assert first["total"] == second["total"] == 4 and "next" not in second
    bad, failed = call(app, app.admin_key, "search_entities", {"q": "198.51.100",
                                                               "cursor": "not-a-cursor"})
    assert failed and bad["code"] == "invalid_request" and "cursor" in bad["hint"]
    # A cursor is good only for the order it was made in.
    other, failed = call(app, app.admin_key, "search_entities",
                         {"q": "198.51.100", "kind": "ip", "limit": 2, "sort": "alerts",
                          "cursor": first["next"]})
    assert failed and other["code"] == "invalid_request"


def test_search_entities_says_when_a_figure_is_an_upper_bound(app):
    # The same address as the source of some events and the destination of others, in
    # one source type: adding the two fields up may count an event twice.
    extra = []
    for number in range(6):
        ecs = {"source": {"ip": "203.0.113.77"}} if number < 4 \
            else {"destination": {"ip": "203.0.113.77"}}
        if number == 0:
            ecs["destination"] = {"ip": "203.0.113.77"}
        extra.append({"_time": "2026-12-24T09:3%d:00Z" % number, "_type": "flow", "ecs": ecs})
    app.engine.add("flows", extra)
    exact, failed = call(app, app.admin_key, "search_entities", {"q": "203.0.113.77"})
    assert not failed, exact
    counted = entity(exact, "ip:203.0.113.77")
    assert counted["events"] == 6 and counted["events_exact"] is True
    assert "upper_bound" not in exact and exact["partial"] is False

    app.service("entities").list_recounts = 0       # as on a page with many such entities
    out, failed = call(app, app.admin_key, "search_entities", {"q": "203.0.113.77"})
    assert not failed, out
    unsure = entity(out, "ip:203.0.113.77")
    assert unsure["events_exact"] is False and unsure["events"] >= 6
    assert out["upper_bound"].startswith("`events` is an upper bound for the 1 entity")
    assert out["partial"] is True
    assert {"what": "events", "kind": None, "field": None, "limit": 0} in out["capped"]
    assert any("upper bound" in note for note in out["notes"])
    page = api(app, app.admin_key, "GET", "/v1/entities?q=203.0.113.77&start=%d&end=%d"
               % (NOW - 7 * 86400, NOW)).json_body()
    assert page["capped"] == out["capped"] and page["notes"] == out["notes"]


def test_search_entities_keeps_to_the_data_scope(app):
    limited = role_key(app, "no-hr", ["agents:use", "query:run"],
                       indexes=["cloudtrail", "okta"])
    out, failed = call(app, limited, "search_entities", {"q": "carol"})
    assert not failed and out["entities"] == [] and out["note"]
    assert "alerts_7d" not in json.dumps(out), "this role reads no alerts"
    seen, _ = call(app, app.admin_key, "search_entities", {"q": "carol"})
    assert entity(seen, "user:carol")["events"] == 2
    masked = role_key(app, "no-names", ["agents:use", "query:run"],
                      masked_fields=["ecs.user.name"])
    hidden, failed = call(app, masked, "search_entities", {"q": "mallory", "kind": "user"})
    assert not failed, hidden
    assert "mallory" not in json.dumps(hidden["entities"])


def test_the_entity_kinds_are_those_of_the_entity_package(app):
    assert "resource" in KINDS
    schemas = {tool.name: tool.input_schema for tool in all_tools()}
    assert schemas["search_entities"]["properties"]["kind"]["enum"] == list(KINDS)
    assert schemas["search_entities"]["properties"]["sort"]["enum"] == \
        ["events", "alerts", "risk"]
    for name in KINDS:
        assert name in schemas["entity_timeline"]["properties"]["entity"]["description"]
    app.engine.add("cloud", [{"_time": "2026-12-24T09:30:00Z", "_type": "aws:cloudtrail",
                              "ecs": {"resource": {"name": "payroll-exports"}}}])
    out, failed = call(app, app.admin_key, "search_entities", {"q": "payroll-exp",
                                                               "kind": "resource"})
    assert not failed, out
    assert [row["entity"] for row in out["entities"]] == ["resource:payroll-exports"]
    line, failed = call(app, app.admin_key, "entity_timeline",
                        {"entity": "resource:payroll-exports"})
    assert not failed and line["events_total"] == 1
    wrong, failed = call(app, app.admin_key, "search_entities", {"q": "ali", "kind": "planet"})
    assert failed


# -- the risk score --------------------------------------------------------------------


def test_search_entities_shows_the_risk_score_of_the_api(app):
    for number, severity in enumerate(("critical", "high")):
        app.store.create("alerts", {
            "rule_id": "rule-%d" % number, "title": "Odd sign-in %d" % number,
            "group": {"ecs.user.name": "mallory"}, "severity": severity, "status": "open"})
    key = role_key(app, "analyst-a", ANALYST)
    span = "start=%d&end=%d" % (NOW - 7 * 86400, NOW)
    out, failed = call(app, key, "search_entities", {"q": "mallory"})
    assert not failed, out
    row = entity(out, "user:mallory")
    item = api(app, key, "GET", "/v1/entities?q=mallory&%s" % span).json_body()["items"][0]
    assert item["risk"]["score"] > 0
    assert row["risk"] == {"score": item["risk"]["score"], "level": item["risk"]["level"],
                           "reasons": [line["text"] for line in item["risk"]["reasons"]][:4]}

    # By risk no name is needed: the list is the entities an alert names, riskiest first.
    listed, failed = call(app, key, "search_entities", {"sort": "risk", "limit": 5})
    assert not failed, listed
    page = api(app, key, "GET", "/v1/entities?sort=risk&limit=5&%s" % span).json_body()
    assert [found["entity"] for found in listed["entities"]] == \
        ["%s:%s" % (found["kind"], found["value"]) for found in page["items"]]
    assert listed["entities"][0]["entity"] == "user:mallory" and listed["sort"] == "risk"
    assert listed["entities"][0]["risk"]["score"] == item["risk"]["score"]
    some, failed = call(app, key, "search_entities", {"kind": "user", "min_risk": 1})
    assert not failed and [found["entity"] for found in some["entities"]] == ["user:mallory"]
    none, failed = call(app, key, "search_entities", {"min_risk": 100})
    assert not failed and none["entities"] == [] and "risk score" in none["note"]

    # Without a name and without the risk order there is nothing to list.
    bare, failed = call(app, key, "search_entities", {})
    assert failed and bare["code"] == "invalid_request" and "sort: risk" in bare["hint"]
    # The score is made of alerts: a role that reads none gets no score and no risk order.
    searcher = role_key(app, "searcher", ["agents:use", "query:run"])
    plain, failed = call(app, searcher, "search_entities", {"q": "mallory"})
    assert not failed and "risk" not in entity(plain, "user:mallory")
    for arguments in ({"sort": "risk"}, {"q": "mallory", "min_risk": 10}):
        refused, failed = call(app, searcher, "search_entities", arguments)
        assert failed and refused["code"] == "forbidden", refused


# -- alert metrics -----------------------------------------------------------------------


def test_get_alert_metrics_is_the_metrics_route_as_the_caller_sees_it(app):
    states = (("critical", "open", "cloudtrail"), ("high", "acknowledged", "cloudtrail"),
              ("high", "closed", "hr"), ("low", "open", "hr"))
    for number, (severity, status, index) in enumerate(states):
        app.store.create("alerts", {
            "rule_id": "rule-%d" % (number % 2), "title": "Alert %d" % number,
            "group": {"ecs.user.name": "mallory"}, "severity": severity, "status": status,
            "indexes": [index], "opened_at": "2026-12-24T09:0%d:00Z" % number})
    key = role_key(app, "analyst-a", ANALYST)
    out, failed = call(app, key, "get_alert_metrics", {})
    assert not failed, out
    page = api(app, key, "GET", "/v1/alerts/metrics?start=%d&end=%d"
               % (NOW - 30 * 86400, NOW)).json_body()
    assert out["totals"] == page["totals"] and out["totals"]["opened"] == 4
    assert out["groups"] == page["groups"] and out["group_by"] == "severity"
    assert out["range"] == {"start": page["start"], "end": page["end"]}
    assert out["sla_targets"] == page["sla_targets"]
    assert out["source"] == "GET /v1/alerts/metrics" and "more" not in out

    by_rule, failed = call(app, key, "get_alert_metrics", {"group_by": "rule", "limit": 1,
                                                           "start": "-7d"})
    assert not failed and len(by_rule["groups"]) == 1 and by_rule["groups_total"] == 2
    assert by_rule["more"].startswith("1 more groups are not shown")
    # The built-in agent role reads alerts, so it may ask.
    agent = key_for(app, ["agent"], "plain-agent")
    asked, failed = call(app, agent, "get_alert_metrics", {})
    assert not failed and asked["totals"]["opened"] == 4
    # A role that reads no alerts is refused, as by the route.
    searcher = role_key(app, "searcher", ["agents:use", "query:run"])
    refused, failed = call(app, searcher, "get_alert_metrics", {})
    assert failed and refused["code"] == "forbidden" and "alerts:read" in json.dumps(refused)
    wrong, failed = call(app, key, "get_alert_metrics", {"start": "-1d", "end": "-2d"})
    assert failed and wrong["code"] == "invalid_time"

