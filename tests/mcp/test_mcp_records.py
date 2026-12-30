"""Alert, case and rule tools, and the one rule that matters most: `propose_rule` can
never produce an active rule."""

import copy
import json

import pytest

from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import Client, agent_request, make_app, sample_events, system_request

RULE = """id: test.failed-console-logins
name: Failed console sign-ins
severity: low
query: eventName=ConsoleLogin ecs.event.outcome=failure
window: 15m
group_by: [ecs.user.name]
tags: [attack.t1110, attack.credential-access]
"""
TESTS = """tests:
  - name: fires on a failed sign-in
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, ecs: {event: {outcome: failure}, user: {name: alice}}}
    expect: {alerts: 1}
  - name: quiet on a successful sign-in
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, ecs: {event: {outcome: success}, user: {name: alice}}}
    expect: {alerts: 0}
"""
STORED = {"id": "aws.iam.key-created", "name": "Access key created", "severity": "high",
          "status": "active", "query": "eventName=CreateAccessKey", "window": "5m",
          "tags": ["attack.t1098.001", "attack.persistence"]}


@pytest.fixture()
def app():
    return make_app()


@pytest.fixture()
def client(app):
    return Client(McpServer(app), system_request())


def ok(client, name, arguments=None):
    payload, failed = client.call(name, arguments)
    assert failed is False, payload
    return payload


def bad(client, name, arguments=None):
    payload, failed = client.call(name, arguments)
    assert failed is True, payload
    assert payload["error"] and payload["hint"], "an error must say how to fix it"
    return payload


def make_alert(app, **changes):
    body = {"rule_id": "aws.iam.key-created", "rule_name": "Access key created",
            "severity": "high", "status": "open", "title": "Access key created for deploy-bot",
            "group": {"ecs.user.name": "bob"}, "count": 3, "tags": ["attack.t1098.001"],
            "created_at": "2026-12-24T09:30:00.000Z", "window_start": "2026-12-24T09:00:00.000Z",
            "window_end": "2026-12-24T09:30:00.000Z", "runbook": "https://example.com/runbook",
            "fields": [{"label": "User", "value": "bob"}],
            "samples": [dict(sample_events()["cloudtrail"][0], _index="cloudtrail")],
            "notes": [{"id": "n1", "author": "dana", "text": "Looking at this.",
                       "time": "2026-12-24T09:40:00.000Z"}]}
    body.update(changes)
    body.setdefault("time", body["created_at"])  # as the product stores an alert
    return app.store.create("alerts", body).id


# -- alerts ------------------------------------------------------------------------------


def test_list_alerts_filters_and_never_changes_anything(app, client):
    first = make_alert(app)
    second = make_alert(app, severity="low", status="closed", title="Old noise",
                        created_at="2026-12-20T09:30:00.000Z")
    before = copy.deepcopy(app.store.find("alerts", first).body)
    out = ok(client, "list_alerts")
    assert {item["id"] for item in out["alerts"]} == {first, second}
    row = [item for item in out["alerts"] if item["id"] == first][0]
    assert row["severity"] == "high" and row["status"] == "open"
    assert row["group"] == "ecs.user.name=bob" and row["count"] == 3
    assert [item["id"] for item in ok(client, "list_alerts", {"status": "open"})["alerts"]] \
        == [first]
    assert [item["id"] for item in ok(client, "list_alerts", {"severity": "low"})["alerts"]] \
        == [second]
    recent = ok(client, "list_alerts", {"start": "-24h"})
    assert [item["id"] for item in recent["alerts"]] == [first]
    assert ok(client, "list_alerts", {"severity": "critical"})["note"].startswith("No alert")
    assert app.store.find("alerts", first).body == before


def test_get_alert_returns_evidence_and_next_steps(app, client):
    alert_id = make_alert(app)
    before = copy.deepcopy(app.store.find("alerts", alert_id).body)
    out = ok(client, "get_alert", {"id": alert_id})
    assert out["id"] == alert_id and out["rule_id"] == "aws.iam.key-created"
    assert out["window_start"] == "2026-12-24T09:00:00.000Z"
    assert out["fields"] == [{"label": "User", "value": "bob"}]
    assert len(out["sample_events"]) == 1
    assert out["sample_events"][0].startswith("2026-12-24T09:00:00.000Z [cloudtrail]")
    assert out["notes"] == [{"at": "2026-12-24T09:40:00.000Z", "author": "dana",
                             "text": "Looking at this."}]
    assert out["runbook"] == "https://example.com/runbook"
    assert any("get_rule" in step for step in out["next_steps"])
    assert "data" in out["reminder"]
    assert app.store.find("alerts", alert_id).body == before, "reading never changes it"
    missing = bad(client, "get_alert", {"id": "alr_missing"})
    assert missing["code"] == "not_found" and "list_alerts" in missing["hint"]


def test_no_tool_can_change_an_alert_status(client):
    names = [tool["name"] for tool in client.result("tools/list")["tools"]]
    for name in names:
        assert not any(word in name for word in ("update", "close", "acknowledge", "delete",
                                                 "assign", "promote", "run_playbook"))
    schema = [tool for tool in client.result("tools/list")["tools"]
              if tool["name"] == "get_alert"][0]["inputSchema"]
    assert sorted(schema["properties"]) == ["id"]


# -- cases -------------------------------------------------------------------------------


def make_case(app, **changes):
    body = {"title": "Key created for deploy-bot", "severity": "high", "status": "open",
            "owner": "dana", "description": "Who made this key?", "alerts": ["alr_1"],
            "notes": [{"id": "note_1", "text": "Asked bob.", "author": "dana",
                       "created_at": "2026-12-24T09:45:00.000000Z", "history": []}],
            "tasks": [{"id": "task_1", "title": "Rotate the key", "done": False}],
            "pins": [{"id": "pin_1", "kind": "event", "event": {"salary": 100000},
                      "origin": {"index": "hr", "event_id": "00000000000007d0"}},
                     {"id": "pin_2", "kind": "query", "query": "eventName=CreateAccessKey",
                      "start": "-24h", "title": "Key creations"}]}
    body.update(changes)
    return app.store.create("cases", body).id


def test_list_and_get_case(app, client):
    case_id = make_case(app)
    make_case(app, title="Old case", status="resolved")
    listed = ok(client, "list_cases", {"status": "open"})
    assert [item["id"] for item in listed["cases"]] == [case_id]
    assert listed["cases"][0]["alerts"] == 1 and listed["cases"][0]["owner"] == "dana"
    out = ok(client, "get_case", {"id": case_id})
    assert out["description"] == "Who made this key?" and out["alert_ids"] == ["alr_1"]
    assert out["notes"] == [{"at": "2026-12-24T09:45:00.000000Z", "author": "dana",
                             "text": "Asked bob."}]
    assert out["tasks"] == [{"title": "Rotate the key", "done": False}]
    assert out["pinned_queries"] == [{"title": "Key creations",
                                      "query": "eventName=CreateAccessKey", "start": "-24h"}]
    assert out["pinned_events"] == 1
    assert out["pinned_event_origins"] == [{"index": "hr", "event_id": "00000000000007d0"}]
    assert "100000" not in json.dumps(out), "a pinned event's content is never shown"
    assert bad(client, "get_case", {"id": "case_missing"})["code"] == "not_found"


def test_add_case_note_needs_cases_write(app):
    case_id = make_case(app)
    server = McpServer(app)
    reader = Client(server, agent_request(app, role={
        "name": "case-reader", "permissions": ["agents:use", "cases:read"], "indexes": ["*"]},
        username="reader-bot"))
    assert "add_case_note" not in [tool["name"] for tool in reader.result("tools/list")["tools"]]
    payload, failed = reader.call("add_case_note", {"case_id": case_id, "text": "hello"})
    assert failed is True and payload["code"] == "forbidden"
    assert "cases:write" in payload["error"] + payload["hint"]
    assert len(app.store.find("cases", case_id).body["notes"]) == 1
    denied = [entry for entry in app.audit_log if entry["outcome"] == "denied"]
    assert denied and denied[-1]["action"] == "mcp.tool.add_case_note"


def test_add_case_note_appends_and_is_attributed(app):
    case_id = make_case(app)
    writer = Client(McpServer(app), agent_request(app, role={
        "name": "case-writer", "permissions": ["agents:use", "cases:read", "cases:write"],
        "indexes": ["*"]}, username="note-bot"))
    out = ok(writer, "add_case_note", {"case_id": case_id, "text": "  Key first seen 09:00Z.  "})
    assert out["saved"] is True and out["case_id"] == case_id
    body = app.store.find("cases", case_id).body
    assert len(body["notes"]) == 2
    note = body["notes"][-1]
    assert note["id"] == out["note_id"] and note["text"] == "Key first seen 09:00Z."
    assert note["author"] == "note-bot (via MCP)" and note["source"] == "mcp"
    assert note["created_at"].startswith("2026-12-24T10:00:00")
    assert body["status"] == "open" and body["title"] == "Key created for deploy-bot"
    assert body["notes"][0]["text"] == "Asked bob.", "existing notes are untouched"
    audit = [entry for entry in app.audit_log if entry["action"] == "mcp.tool.add_case_note"]
    assert audit and audit[-1]["outcome"] == "success"
    assert bad(writer, "add_case_note", {"case_id": "case_missing", "text": "x"})["code"] \
        == "not_found"
    blank = writer.request("tools/call", {"name": "add_case_note",
                                          "arguments": {"case_id": case_id, "text": ""}})
    assert blank["result"]["isError"] is True


# -- rules -------------------------------------------------------------------------------


def test_list_and_get_rules(app, client):
    app.store.create("rules", dict(STORED))
    app.store.create("rules", {"id": "okta.sign-in-burst", "name": "Sign-in burst",
                               "severity": "low", "status": "staging",
                               "query": "_type=okta | stats count() as n | where n > 5",
                               "window": "5m", "tags": ["attack.t1110"]})
    out = ok(client, "list_rules")
    assert out["matching"] == 2
    assert {item["id"] for item in out["rules"]} == {"aws.iam.key-created", "okta.sign-in-burst"}
    assert [item["id"] for item in ok(client, "list_rules", {"status": "staging"})["rules"]] \
        == ["okta.sign-in-burst"]
    for tag in ("attack.t1098", "t1098", "attack.persistence", "persistence", "T1098.001"):
        found = ok(client, "list_rules", {"tag": tag})
        assert [item["id"] for item in found["rules"]] == ["aws.iam.key-created"], tag
    assert ok(client, "list_rules", {"tag": "t9999"})["note"].startswith("No rule")
    rule = ok(client, "get_rule", {"id": "aws.iam.key-created"})
    assert rule["rule"]["query"] == "eventName=CreateAccessKey" and rule["tests"] == 0
    assert bad(client, "get_rule", {"id": "nope.rule"})["code"] == "not_found"


@pytest.mark.parametrize("status", ["active", "paused", "staging", None, "ACTIVE", "enabled"])
def test_propose_rule_always_saves_staging(app, client, status):
    text = RULE + TESTS + ("" if status is None else "status: %s\n" % status)
    payload, failed = client.call("propose_rule", {"yaml": text})
    saved = app.store.find("rules", "test.failed-console-logins")
    if failed:
        # a status the rule format does not know is refused outright: nothing is stored
        assert status in ("ACTIVE", "enabled") and payload["code"] == "invalid_rule"
        assert saved is None
        return
    assert payload["saved"] is True and payload["status"] == "staging"
    assert payload["tests"] == {"passed": 2, "failed": 0}
    assert saved.body["status"] == "staging"
    assert ("note" in payload) == (status in ("active", "paused"))
    assert [record.body["status"] for record in app.store.list("rules").items] == ["staging"]


def test_propose_rule_cannot_overwrite_an_active_or_paused_rule(app, client):
    for status in ("active", "paused"):
        rule_id = "test.existing-%s" % status
        app.store.create("rules", dict(STORED, id=rule_id, status=status))
        before = copy.deepcopy(app.store.find("rules", rule_id).body)
        text = (RULE + TESTS).replace("test.failed-console-logins", rule_id)
        out = bad(client, "propose_rule", {"yaml": text})
        assert out["code"] == "conflict" and "new id" in out["hint"]
        assert app.store.find("rules", rule_id).body == before


def test_propose_rule_may_replace_its_own_staging_rule(app, client):
    assert ok(client, "propose_rule", {"yaml": RULE + TESTS})["replaced_staging_rule"] is False
    again = ok(client, "propose_rule", {"yaml": (RULE + TESTS).replace("severity: low",
                                                                      "severity: medium")})
    assert again["replaced_staging_rule"] is True
    body = app.store.find("rules", "test.failed-console-logins").body
    assert body["severity"] == "medium" and body["status"] == "staging"


def test_propose_rule_refuses_untested_failing_and_invalid_rules(app, client):
    assert bad(client, "propose_rule", {"yaml": RULE})["code"] == "tests_required"
    failing = RULE + TESTS.replace("expect: {alerts: 1}", "expect: {alerts: 0}")
    out = bad(client, "propose_rule", {"yaml": failing})
    assert out["code"] == "tests_failed" and out["failures"]
    broken = bad(client, "propose_rule", {"yaml": RULE.replace(
        "eventName=ConsoleLogin ecs.event.outcome=failure", "eventName=(") + TESTS})
    assert broken["code"] == "invalid_rule"
    assert bad(client, "propose_rule", {"yaml": "- just\n- a list\n"})["code"] == "invalid_rule"
    assert bad(client, "propose_rule", {"yaml": "id: [unclosed"})["code"] == "invalid_rule"
    assert bad(client, "propose_rule", {"yaml": RULE.replace("severity: low\n", "") + TESTS}
               )["code"] == "invalid_rule"
    assert app.store.list("rules").items == [], "nothing was stored by a refused proposal"


def test_propose_rule_as_the_agent_role_is_authorised_and_audited(app):
    client = Client(McpServer(app), agent_request(app))
    out = ok(client, "propose_rule", {"yaml": RULE + TESTS + "status: active\n"})
    assert out["status"] == "staging"
    body = app.store.find("rules", "test.failed-console-logins").body
    assert body["status"] == "staging" and "triage-bot" in body["author"]
    audit = [entry for entry in app.audit_log if entry["action"] == "mcp.tool.propose_rule"]
    assert audit and audit[-1]["outcome"] == "success"
    # a caller without rules:write cannot propose at all
    reader = Client(McpServer(app), agent_request(app, role={
        "name": "rule-reader", "permissions": ["agents:use", "rules:read", "query:run"],
        "indexes": ["*"]}, username="reader-bot"))
    payload, failed = reader.call("propose_rule", {"yaml": RULE.replace(
        "test.failed-console-logins", "test.other-rule") + TESTS})
    assert failed is True and payload["code"] == "forbidden"
    assert app.store.find("rules", "test.other-rule") is None


def test_no_tool_call_sequence_leaves_a_non_staging_rule(app, client):
    """Every rule in the store after a mix of proposals is in staging."""
    texts = [RULE + TESTS, RULE + TESTS + "status: active\n",
             (RULE + TESTS).replace("test.failed-console-logins", "test.second") +
             "status: paused\n", RULE, "status: active\n"]
    for text in texts:
        client.call("propose_rule", {"yaml": text})
    statuses = {record.id: record.body.get("status") for record in app.store.list("rules").items}
    assert statuses == {"test.failed-console-logins": "staging", "test.second": "staging"}


# -- backtest ----------------------------------------------------------------------------


def test_backtest_rule_from_text_and_from_the_store(app, client):
    out = ok(client, "backtest_rule", {"yaml": RULE, "start": "-2h"})
    assert out["rule_id"] == "test.failed-console-logins"
    assert out["range"] == {"start": "2026-12-24T08:00:00Z", "end": "2026-12-24T10:00:00Z"}
    assert out["window"] == "15m" and out["method"] == "replay"
    assert out["events_read"] == 4, "four failed console sign-ins in the sample data"
    assert out["alerts"] == 4 and out["groups"] == 2
    assert out["top_groups"] == [["ecs.user.name=alice", 2, 28], ["ecs.user.name=bob", 2, 23]]
    assert out["days"] == [["2026-12-24", 4, 51]]
    assert out["examples"][0]["group"] == "ecs.user.name=alice"
    assert "Nothing was written" in out["note"]
    assert app.store.list("rules").items == [] and app.store.list("alerts").items == []
    ok(client, "propose_rule", {"yaml": RULE + TESTS})
    stored = ok(client, "backtest_rule", {"rule_id": "test.failed-console-logins",
                                          "start": "-2h"})
    assert stored["alerts"] == 4
    quiet = ok(client, "backtest_rule", {"yaml": RULE, "start": "2026-12-20T00:00:00Z",
                                         "end": "2026-12-21T00:00:00Z"})
    assert quiet["alerts"] == 0 and quiet["days"] == [] and quiet["top_groups"] == []


def test_backtest_rule_errors(client):
    assert bad(client, "backtest_rule", {})["code"] == "invalid_request"
    assert bad(client, "backtest_rule", {"rule_id": "a.rule", "yaml": RULE})["code"] \
        == "invalid_request"
    assert bad(client, "backtest_rule", {"rule_id": "missing.rule"})["code"] == "not_found"
    assert bad(client, "backtest_rule", {"yaml": RULE, "start": "-400d"})["code"] \
        == "invalid_request"


def test_backtest_reads_events_as_the_caller(app):
    limited = Client(McpServer(app), agent_request(app, role={
        "name": "okta-only", "permissions": ["agents:use", "rules:read", "query:run"],
        "indexes": ["okta"]}))
    out, failed = limited.call("backtest_rule", {"yaml": RULE, "start": "-2h"})
    assert failed is False, out
    assert out["alerts"] == 0 and out["events_read"] == 0, "cloudtrail is hidden from this role"
    assert all(entry["source"] == "mcp" for entry in app.queries)
