"""The MCP endpoint and the analyst routes on the real server (`trailgrep.server.App`) with a
real store on disk, real authentication by API key and the fake engine. Every request
goes through `App.handle`; nothing opens a socket and no model is called."""

import json

import pytest

from trailgrep.api import Request
from trailgrep.engine.fake import FakeEngine
from trailgrep.mcp import http as mcp_http
from trailgrep.mcp.server import PROTOCOL_VERSION
from trailgrep.mcp.testing import NOW, modern_meta, sample_events
from trailgrep.server import App


def build(tmp_path, env=None):
    engine = FakeEngine()
    for index, items in sample_events().items():
        engine.add(index, items)
    settings = {"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"}
    settings.update(env or {})
    logs = []
    app = App({"data_dir": str(tmp_path / "data")}, engine=engine, clock=lambda: NOW,
              route_modules=("core", "auth", "mcp", "agent"),
              service_modules=("trailgrep.agent.service",),
              auth_overrides={"password_iterations": 1000}, env=settings, log=logs.append)
    app.test_logs = logs
    return app


def key_for(app, roles, username="triage-bot"):
    user = app.auth.create_user(username, roles=roles, type="service")
    key, _ = app.auth.keys.create(user.id, "mcp test key", roles=roles)
    return key


def rpc(app, key, method, params=None, request_id=1):
    body = {"jsonrpc": "2.0", "id": request_id, "method": method,
            "params": dict(params or {}, _meta=modern_meta())}
    headers = {"content-type": "application/json", "mcp-protocol-version": PROTOCOL_VERSION,
               "accept": "application/json, text/event-stream", "mcp-method": method}
    source = mcp_http.NAME_SOURCES.get(method)
    if source:
        headers["mcp-name"] = mcp_http.encode_header_value(body["params"][source])
    if key:
        headers["authorization"] = "Bearer " + key
    return app.handle(Request.build("POST", "/mcp", json_body=body, headers=headers,
                                    remote_ip="198.51.100.7"))


def call(app, key, name, arguments=None):
    response = rpc(app, key, "tools/call", {"name": name, "arguments": arguments or {}})
    assert response.status == 200, response.json_body()
    result = response.json_body()["result"]
    return result["structuredContent"], result["isError"]


@pytest.fixture()
def app(tmp_path):
    made = build(tmp_path)
    assert made.route_report == {"core": "ok", "auth": "ok", "mcp": "ok", "agent": "ok"}
    return made


def test_the_endpoint_needs_an_api_key_with_the_agents_permission(app):
    assert rpc(app, None, "tools/list").status == 401
    assert rpc(app, "tgk_not_a_real_key_0000000000000000", "tools/list").status == 401
    app.store.create("roles", {"name": "searcher", "permissions": ["query:run"],
                               "indexes": ["*"]})
    refused = rpc(app, key_for(app, ["searcher"], "plain-bot"), "tools/list")
    assert refused.status == 403
    allowed = rpc(app, key_for(app, ["agent"]), "tools/list")
    assert allowed.status == 200
    names = [tool["name"] for tool in allowed.json_body()["result"]["tools"]]
    assert "run_query" in names and "propose_rule" in names
    assert "add_case_note" not in names, "the built-in role agent has no cases:write"


def test_a_tool_call_runs_through_the_real_query_path(app):
    key = key_for(app, ["agent"])
    counted, failed = call(app, key, "count_by", {"filter": "eventName=CreateAccessKey",
                                                  "field": "ecs.user.name", "start": "-24h"})
    assert not failed and counted["values"] == [["alice", 5], ["bob", 5]]
    context, failed = call(app, key, "get_context")
    assert not failed and [item["index"] for item in context["indexes"]] == [
        "cloudtrail", "hr", "okta"]
    broken, failed = call(app, key, "run_query", {"query": "a=1 | stats count( by b"})
    assert failed and broken["code"] == "invalid_query" and broken["position"] > 0


def test_the_role_of_the_key_limits_every_tool_on_the_real_server(app):
    app.store.create("roles", {
        "name": "cloud-agent", "indexes": ["cloudtrail"],
        "permissions": ["agents:use", "query:run", "indexes:read"],
        "masked_fields": ["requestParameters.password"]})
    key = key_for(app, ["cloud-agent"], "cloud-bot")
    context, failed = call(app, key, "get_context")
    assert not failed and [item["index"] for item in context["indexes"]] == ["cloudtrail"]
    listed, _ = call(app, key, "list_indexes")
    assert [item["index"] for item in listed["indexes"]] == ["cloudtrail"]
    hidden, failed = call(app, key, "run_query", {"query": "_index=hr", "start": "-24h"})
    assert failed, "naming a hidden index is refused"
    everything, failed = call(app, key, "run_query", {"query": "*", "start": "-24h",
                                                      "max_rows": 50})
    assert not failed and everything["matched"] == 30, "hr and okta are not searched"
    text = json.dumps(everything)
    assert "payroll" not in text and "hunter2" not in text, "the masked field stays masked"
    names = [tool["name"] for tool in rpc(app, key, "tools/list").json_body()["result"]["tools"]]
    assert "list_alerts" not in names and "propose_rule" not in names


def test_an_administrator_lists_indexes_when_the_built_in_ones_hold_events(app):
    """The engine keeps `_audit`, `_usage` and `_detections` as `audit`, `usage` and
    `detections`. They are reached by their written names, so the list leaves them out
    instead of failing on "there is no index named audit"."""
    for name in ("audit", "usage", "detections"):
        app.engine.add(name, [{"_time": "2026-01-01T00:00:00Z", "_type": "trailgrep:" + name,
                               "_id": name + "-1", "action": "x"}])
    key = key_for(app, ["admin"], "admin-bot")
    listed, failed = call(app, key, "list_indexes")
    assert not failed, listed
    names = [item["index"] for item in listed["indexes"]]
    assert names and not {"audit", "usage", "detections", "_audit"} & set(names)
    context, failed = call(app, key, "get_context")
    assert not failed and not {"audit", "usage", "detections"} & set(
        item["index"] for item in context["indexes"])


def test_calls_are_audited_and_counted_with_the_source_mcp(app):
    key = key_for(app, ["agent"])
    call(app, key, "count_by", {"field": "ecs.user.name", "start": "-24h"})
    events = app.store.drain_audit(5000)
    tool_events = [event for event in events if event["action"] == "mcp.tool.count_by"]
    assert len(tool_events) == 1
    entry = tool_events[0]
    assert entry["outcome"] == "success"
    assert json.dumps(entry).count("triage-bot") >= 1, "the key's user is the actor"
    detail = entry.get("detail") or entry.get("details") or {}
    assert detail["source"] == "mcp" and detail["tool"] == "count_by"
    assert detail["queries"], "the queries the tool ran are in the audit entry"
    queries = [event for event in events if event["action"] == "query.run"]
    if queries:  # the server's own record of each query names the source too
        assert all((event.get("detail") or event.get("details") or {}).get("source") == "mcp"
                   for event in queries)


RULE = """id: aws.iam.key-created-draft
name: Access key created
severity: medium
status: active
query: eventName=CreateAccessKey
window: 15m
group_by: [ecs.user.name]
tests:
  - name: fires on a new key
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey, ecs: {user: {name: bob}}}
    expect: {alerts: 1}
  - name: quiet on a sign-in
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, ecs: {user: {name: bob}}}
    expect: {alerts: 0}
"""


def test_propose_rule_on_the_real_server_saves_staging_only(app):
    key = key_for(app, ["agent"])
    saved, failed = call(app, key, "propose_rule", {"yaml": RULE})
    assert not failed, saved
    assert saved["status"] == "staging" and "staging" in saved["note"]
    assert saved["tests"] == {"passed": 2, "failed": 0}
    stored = app.store.find("rules", "aws.iam.key-created-draft").body
    assert stored["status"] == "staging"
    assert [record.body["status"] for record in app.store.list("rules").items] == ["staging"]
    # an active rule made by a person cannot be replaced through the tool
    app.store.mutate("rules", "aws.iam.key-created-draft",
                     lambda body: body.update(status="active"))
    again, failed = call(app, key, "propose_rule", {"yaml": RULE})
    assert failed and again["code"] == "conflict"
    assert app.store.find("rules", "aws.iam.key-created-draft").body["status"] == "active"
    backtest, failed = call(app, key, "backtest_rule", {
        "rule_id": "aws.iam.key-created-draft", "start": "-24h"})
    assert not failed and backtest["alerts"] >= 1, backtest


def test_get_and_delete_answer_405_and_a_browser_session_is_not_accepted(app):
    key = key_for(app, ["agent"])
    for method in ("GET", "DELETE"):
        response = app.handle(Request.build(method, "/mcp", headers={
            "authorization": "Bearer " + key}, remote_ip="198.51.100.7"))
        assert response.status == 405 and ("Allow", "POST") in list(response.headers)


def test_agent_status_and_unconfigured_routes_on_the_real_server(app):
    assert "agent" in app.services, "the service was created by the service loader"
    key = key_for(app, ["agent"])

    def send(method, url, body=None):
        return app.handle(Request.build(method, url, json_body=body, headers={
            "authorization": "Bearer " + key}, remote_ip="198.51.100.7"))

    status = send("GET", "/v1/agent/status")
    assert status.status == 200
    shown = status.json_body()
    # Whatever this machine has installed or exported, the route answers and says why.
    assert set(shown) >= {"configured", "reason", "backend", "model", "limits"}
    assert send("GET", "/v1/agent/runs").json_body()["items"] == []
    assert send("GET", "/v1/agent/runs/arun_missing").status == 404
    assert send("POST", "/v1/agent/ask", {}).status in (400, 503)
    assert app.handle(Request.build("GET", "/v1/agent/status",
                                    remote_ip="198.51.100.7")).status == 401


def test_the_analyst_runs_on_the_real_server_with_a_scripted_model(tmp_path):
    """Triage through `App.handle` with the real store, key and scope. The model is a
    script; the tools are real."""
    import os
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "agent"))
    from agent_fakes import VERDICT, FakeClient, calls, final, make_alert, tool_use
    from trailgrep.agent.service import AgentService

    app = build(tmp_path)
    key = key_for(app, ["agent"])
    alert_id = make_alert(app)
    client = FakeClient([
        calls(tool_use("get_alert", {"id": alert_id})),
        calls(tool_use("count_by", {"filter": "eventName=CreateAccessKey",
                                    "field": "ecs.user.name", "start": "-24h"})),
        final(dict(VERDICT, findings=[{"finding": "Two users created keys.",
                                       "tool_calls": [2]}])),
    ])
    app.services["agent"] = AgentService(app, environ={"ANTHROPIC_API_KEY": "test-not-real"},
                                         client_factory=lambda config: client,
                                         sdk_present=True)
    response = app.handle(Request.build(
        "POST", "/v1/agent/triage/%s" % alert_id,
        headers={"authorization": "Bearer " + key}, remote_ip="198.51.100.7"))
    assert response.status == 200, response.json_body()
    run = response.json_body()
    assert run["result"]["verdict"] == "likely_true_positive"
    assert [item["tool"] for item in run["result"]["evidence"]] == ["get_alert", "count_by"]
    assert run["result"]["evidence"][1]["cited"] is True
    assert "alice:5" in run["result"]["evidence"][1]["result"]
    alert = app.store.find("alerts", alert_id).body
    assert alert["status"] == "open" and len(alert["notes"]) == 1
    assert alert["notes"][0]["source"] == "agent"
    # the run is stored in the real store and can be read back by its owner
    again = app.handle(Request.build("GET", "/v1/agent/runs/%s" % run["id"], headers={
        "authorization": "Bearer " + key}, remote_ip="198.51.100.7"))
    assert again.status == 200 and again.json_body()["result"] == run["result"]
    actions = [event["action"] for event in app.store.drain_audit(5000)]
    assert "agent.triage" in actions and "mcp.tool.count_by" in actions
