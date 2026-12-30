"""Alerts an agent opens over MCP, the playbook they start, and a save during that pass.

The MCP server has no tool that runs, approves or saves a playbook. An agent still has
one way to a run: `backtest_rules` with `open_alerts: true` opens alerts, and an alert
that fits a playbook with the `alert` trigger starts it through the timer, as any alert
does. The first test below shows that way in as it is today; the second depends on it.

What a user would lose otherwise: an administrator raises `approvals_required` of the
playbook from 1 to 2 while the timer is working through the alerts the agent opened. A
run that names the saved version and still carries the number of approvals of the
version before would be sent after one person approved it. And runs of the saved
version for alerts that were raised before the save are runs the docs say never start.

What the docs promise (docs/site/respond/index.md, "Triggers" and "Approval"): a
playbook runs once per alert, only for alerts raised after it was last saved, and that
holds for a save made while the alerts are being worked through; a run is made from one
version of the playbook, with everything that version asks for.

This is the real server app with a real store, real API keys and the fake engine. The
tool call goes through `/mcp` as an agent's key sends it. The playbook service is given a
transport that records and answers. Nothing is timed: the clock is set by hand, and the
save is made when the timer has taken the first alert and has not yet created its run.
"""

import json

import pytest

from trailgrep.api import Request
from trailgrep.engine.fake import FakeEngine
from trailgrep.mcp import http as mcp_http
from trailgrep.mcp.server import PROTOCOL_VERSION, McpServer
from trailgrep.mcp.testing import (NOW, Client, make_app, modern_meta, sample_events,
                                   system_request)
from trailgrep.respond.service import RespondService
from trailgrep.server import App
from trailgrep.sinks.model import Response as Sent

RULE = """\
id: test.key-created
name: Access key created
severity: high
status: active
query: _index=cloudtrail eventName=CreateAccessKey
window: 15m
every: 5m
group_by: [ecs.user.name]
"""
PLAYBOOK = {
    "name": "Access key created",
    "trigger": "alert",
    "match": {"rule_id": ["test.key-created"]},
    "steps": [
        {"id": "note", "action": "add_alert_note",
         "params": {"note": "Playbook started for {{ alert.rule_id }}"}},
        {"id": "tell", "action": "webhook", "params": {
            "url": "https://soar.example.com/hooks/key", "json": {"alert": "{{ alert.id }}"}}},
    ],
}
#: What a role needs for `backtest_rules` with `open_alerts`.
RESPONDER = ["agents:use", "query:run", "indexes:read", "rules:read", "rules:write",
             "alerts:read", "alerts:write"]


class Clock(object):
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class Recorder(object):
    """A transport that sends nothing: it keeps each request and answers 200."""

    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return Sent(200, {}, b"{}")


def key_for(app, roles, username):
    user = app.auth.create_user(username, roles=roles, type="service")
    key, _ = app.auth.keys.create(user.id, "test key", roles=roles)
    return key


def api(app, key, method, path, body=None):
    return app.handle(Request.build(method, path, json_body=body,
                                    headers={"authorization": "Bearer " + key}))


def call_tool(app, key, name, arguments):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments, "_meta": modern_meta()}}
    headers = {"content-type": "application/json", "mcp-protocol-version": PROTOCOL_VERSION,
               "accept": "application/json, text/event-stream", "mcp-method": "tools/call",
               "mcp-name": mcp_http.encode_header_value(name),
               "authorization": "Bearer " + key}
    response = app.handle(Request.build("POST", "/mcp", json_body=body, headers=headers))
    assert response.status == 200, response.json_body()
    result = response.json_body()["result"]
    assert result["isError"] is False, result["structuredContent"]
    return result["structuredContent"]


@pytest.fixture()
def server(tmp_path):
    """The playbook was saved two hours ago. Now an agent whose role may open alerts
    has `backtest_rules` open the alerts the rule would have raised in the last hour."""
    engine = FakeEngine()
    for index, items in sample_events().items():
        engine.add(index, items)
    clock = Clock(NOW - 7200)
    app = App({"data_dir": str(tmp_path / "data")}, engine=engine, clock=clock,
              auth_overrides={"password_iterations": 1000},
              env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"},
              log=lambda message: None)
    try:
        admin = key_for(app, ["admin"], "root-bot")
        assert api(app, admin, "POST", "/v1/rules", {"yaml": RULE}).status == 201
        wire = Recorder()
        respond = RespondService(app, transport=wire, sleep=lambda seconds: None)
        app.services["respond"] = respond
        made = api(app, admin, "POST", "/v1/playbooks", PLAYBOOK)
        assert made.status == 201, made.json_body()
        clock.now = NOW
        app.store.create("roles", {"name": "responder", "permissions": RESPONDER,
                                   "indexes": ["*"]})
        agent = key_for(app, ["responder"], "responder-bot")
        opened = call_tool(app, agent, "backtest_rules", {
            "start": "-1h", "open_alerts": True, "rule_ids": ["test.key-created"]})
        alerts = api(app, admin, "GET", "/v1/alerts").json_body()["items"]
        assert opened["summary"]["alerts_opened"] == len(alerts) >= 2
        assert {alert["origin"] for alert in alerts} == {"backtest"}
        yield app, admin, respond, wire, made.json_body()["id"], alerts
    finally:
        app.close()


def runs_of(app, admin):
    return api(app, admin, "GET", "/v1/playbook-runs?limit=100").json_body()["items"]


def test_no_tool_runs_approves_or_saves_a_playbook():
    """With every permission. A tool that is added for it has to come with what a run
    asked for through the API has: one version of the playbook, and its approvals."""
    client = Client(McpServer(make_app()), system_request())
    tools, cursor = [], None
    while True:
        page = client.result("tools/list", {"cursor": cursor} if cursor else None)
        tools.extend(page["tools"])
        cursor = page.get("nextCursor")
        if not cursor:
            break
    about = [tool["name"] for tool in tools if "playbook" in json.dumps(tool).lower()]
    assert len(tools) > 20 and about == [], about
    for name in ("run_playbook", "approve_playbook_run", "update_playbook"):
        reply = client.request("tools/call", {"name": name, "arguments": {}})
        assert "Unknown tool" in reply["error"]["message"], reply


def test_an_alert_an_agent_opens_over_mcp_starts_its_playbook_once(server):
    app, admin, respond, wire, playbook_id, alerts = server
    assert respond.tick()["started"] == len(alerts)
    runs = runs_of(app, admin)
    assert sorted(run["alert_id"] for run in runs) == sorted(alert["id"] for alert in alerts)
    for run in runs:
        whole = api(app, admin, "GET", "/v1/playbook-runs/" + run["id"]).json_body()
        assert (whole["trigger"], whole["requested_by"]) == ("alert", "system")
        assert (whole["playbook_version"], whole["approvals_required"]) == (1, 1)
        # The note is written at once. The webhook waits for a person, as it always does.
        assert [step["status"] for step in whole["steps"]] == ["succeeded",
                                                               "awaiting_approval"]
    assert wire.requests == []
    assert respond.tick()["started"] == 0 and len(runs_of(app, admin)) == len(alerts)


def test_a_save_while_the_timer_takes_the_alerts_an_agent_opened_starts_no_run_of_the_saved_version(
        server):
    app, admin, respond, wire, playbook_id, alerts = server
    real = respond._alert
    saved = []

    def the_alert_is_taken_then_the_save(*args, **kwargs):
        if not saved:
            saved.append(api(app, admin, "PATCH", "/v1/playbooks/" + playbook_id,
                             {"approvals_required": 2}))
        return real(*args, **kwargs)

    respond._alert = the_alert_is_taken_then_the_save
    first = respond.tick()
    respond._alert = real
    second = respond.tick()          # the pass after it, with the saved playbook

    assert saved and saved[0].status == 200, saved and saved[0].json_body()
    stored = api(app, admin, "GET", "/v1/playbooks/" + playbook_id).json_body()
    assert (stored["version"], stored["approvals_required"]) == (2, 2)
    runs = [api(app, admin, "GET", "/v1/playbook-runs/" + run["id"]).json_body()
            for run in runs_of(app, admin)]
    mixed = [run["id"] for run in runs
             if run["playbook_version"] == 2 and run["approvals_required"] < 2]
    assert mixed == [], (
        "version 2 of the playbook asks for 2 approvals; the timer started %d run(s) of "
        "version 2 that one person can approve: %r" % (len(mixed), mixed))
    late = [run["alert_id"] for run in runs if run["playbook_version"] == 2]
    assert late == [], (
        "the alerts were raised before the playbook was saved; %d of them got a run of "
        "the saved version (passes: %r then %r)" % (len(late), first, second))
    # Whatever the pass had started of the earlier version is cancelled by the save.
    assert [run["status"] for run in runs if run["status"] != "cancelled"] == []
    assert wire.requests == []
