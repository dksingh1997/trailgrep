"""No tool hands an alert of the audit log to an API key without `audit:read`.

The tools answer from the same stored alerts, cases and detections as the routes. A key
whose role reads every index was shown all of them as they are stored, and `*` reaches
no built-in index: `list_alerts` and `get_alert` gave an assistant the account and the
addresses out of audit events its role may not read.

The whole server answers (every route module, every service) with real authentication
by API key; every call goes through `App.handle` and the MCP endpoint.
"""

import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "server"))

from built_in_world import ADDRESSES, RULE, WHO, by_search, key_for, people  # noqa: E402
from scope_world import whole_app  # noqa: E402
from server_testlib import Client, Clock  # noqa: E402
from test_mcp_server_app import call  # noqa: E402


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(tmp_path, clock):
    made = whole_app(tmp_path, [], clock)
    yield made
    made.close()


@pytest.fixture
def admin(app):
    client = Client(app)
    assert client.setup().status == 201
    return client


@pytest.fixture
def world(app, admin, clock):
    """The alert of the audit log in a case, written to `_detections` as well, and one
    API key for each of the roles `auditor` and `triage`."""
    people(app, admin)
    alert_id = by_search(app, admin, clock, "events")[0]
    made = admin.post("/v1/cases", {"title": "Refused sign-ins", "alerts": [alert_id]})
    assert made.status == 201, made.data()
    app.services["sysindex"].drain_outbox()
    app.services["sysindex"].flush()
    return {"alert": alert_id, "case": made.json_body()["id"],
            "auditor": key_for(app, "auditor", "auditor-bot"),
            "triage": key_for(app, "triage", "triage-bot")}


def ok(app, key, name, arguments=None):
    payload, failed = call(app, key, name, arguments)
    assert failed is False, payload
    return payload


def bad(app, key, name, arguments=None):
    payload, failed = call(app, key, name, arguments)
    assert failed is True, payload
    return payload


def tells(payload, world):
    """True when an answer holds something of the alert or of the audit events."""
    text = json.dumps(payload)
    return any(word in text for word in [world["alert"], WHO] + ADDRESSES)


def test_the_alert_tools(app, world):
    key = world["triage"]
    listed = ok(app, key, "list_alerts")
    assert listed["alerts"] == [] and listed["returned"] == 0
    missing = bad(app, key, "get_alert", {"id": world["alert"]})
    assert missing["code"] == "not_found" and WHO not in json.dumps(missing)
    assert ok(app, key, "get_alert_metrics")["totals"]["opened"] == 0
    assert ok(app, key, "get_alert_metrics", {"group_by": "rule"})["totals"]["open"] == 0
    # The control: the key that may read the audit log is told all of it.
    key = world["auditor"]
    assert [alert["id"] for alert in ok(app, key, "list_alerts")["alerts"]] == [world["alert"]]
    assert tells(ok(app, key, "get_alert", {"id": world["alert"]}), world)
    assert ok(app, key, "get_alert_metrics")["totals"]["opened"] == 1


def test_the_case_tools(app, world):
    key = world["triage"]
    assert ok(app, key, "list_cases") == {"cases": [], "returned": 0}
    for name, arguments in (("get_case", {"id": world["case"]}),
                            ("add_case_note", {"case_id": world["case"], "text": "hello"})):
        missing = bad(app, key, name, arguments)
        assert missing["code"] == "not_found" and not tells(missing, world), name
    assert app.store.get("cases", world["case"]).body.get("notes") in (None, [])
    key = world["auditor"]
    assert [case["id"] for case in ok(app, key, "list_cases")["cases"]] == [world["case"]]
    assert ok(app, key, "get_case", {"id": world["case"]})["alert_ids"] == [world["alert"]]
    assert ok(app, key, "add_case_note", {"case_id": world["case"], "text": "hello"})["saved"]


SEARCHES = [
    ("run_query", {"query": "_index=_detections", "start": "-24h"}),
    ("run_query", {"query": "_index=_detections | stats count() as n by rule_id",
                   "start": "-24h"}),
    ("run_query", {"query": "_index=_detections | fields title, samples, provenance",
                   "start": "-24h"}),
    ("count_by", {"filter": "_index=_detections", "field": "rule_id", "start": "-24h"}),
    ("count_by", {"filter": "_index=_detections", "field": "group.user", "start": "-24h"}),
    ("top_fields", {"index": "_detections", "start": "-24h"}),
]


@pytest.mark.parametrize("name, arguments", SEARCHES,
                         ids=["events", "stats", "fields", "rules", "users", "top"])
def test_the_search_tools_find_no_detection_of_it(app, world, name, arguments):
    payload, _ = call(app, world["triage"], name, arguments)
    assert not tells(payload, world) and RULE not in json.dumps(payload), payload


def test_the_search_tools_find_it_for_the_key_that_reads_the_audit_log(app, world):
    key = world["auditor"]
    found = ok(app, key, "run_query", {"query": "_index=_detections", "start": "-24h"})
    assert found["rows_total"] == 1 and tells(found, world)
    counted = ok(app, key, "count_by", {"filter": "_index=_detections", "field": "rule_id",
                                        "start": "-24h"})
    assert counted["values"] == [[RULE, 1]]
    # And the audit events themselves, as before: with the permission only.
    assert tells(ok(app, key, "get_event", {"id": "a-0", "index": "_audit"}), world)
    refused = bad(app, world["triage"], "get_event", {"id": "a-0", "index": "_audit"})
    assert refused["code"] == "forbidden" and not tells(refused, world)


def test_the_entity_tools(app, world):
    key = world["triage"]
    listed = ok(app, key, "search_entities", {"kind": "user", "sort": "risk"})
    assert listed["entities"] == [] and not tells(listed, world)
    by_name = ok(app, key, "search_entities", {"kind": "user", "q": "ledger"})
    assert RULE not in json.dumps(by_name) and world["alert"] not in json.dumps(by_name)
    assert [item.get("alerts_7d") for item in by_name["entities"]] in ([], [0])
    key = world["auditor"]
    listed = ok(app, key, "search_entities", {"kind": "user", "sort": "risk"})
    assert [(item["entity"], item["alerts_7d"]) for item in listed["entities"]] \
        == [("user:" + WHO, 1)]
    assert listed["entities"][0]["risk"]["score"] > 0


def test_the_built_in_role_for_assistants_does_not_read_the_audit_log(app, world):
    """`agent` holds `alerts:read` and every index, and not `audit:read`."""
    key = key_for(app, "agent", "plain-bot")
    assert ok(app, key, "list_alerts")["alerts"] == []
    assert bad(app, key, "get_alert", {"id": world["alert"]})["code"] == "not_found"
    found = ok(app, key, "run_query", {"query": "_index=_detections", "start": "-24h"})
    assert found["rows_total"] == 0 and not tells(found, world)
