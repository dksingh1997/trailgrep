"""The SDK returns no alert of the audit log to an API key without `audit:read`.

The SDK asks the same routes as the console. A key whose role reads every index was
shown every stored alert, and `*` reaches no built-in index: `client.alerts.list()`
gave a script the account and the addresses out of audit events its key may not read.

The whole server answers (every route module, every service) through `LocalTransport`
with real authentication by API key. Nothing opens a socket.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "server"))

from built_in_world import RULE, WHO, by_search, key_for, people  # noqa: E402
from scope_world import whole_app  # noqa: E402
from server_testlib import Client as Browser, Clock  # noqa: E402

from trailgrep.sdk import ApiError, Client, LocalTransport  # noqa: E402


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(tmp_path, clock):
    made = whole_app(tmp_path, [], clock)
    yield made
    made.close()


@pytest.fixture
def world(app, clock):
    """The alert of the audit log in a case, written to `_detections` as well."""
    admin = Browser(app)
    assert admin.setup().status == 201
    people(app, admin)
    alert_id = by_search(app, admin, clock, "events")[0]
    made = admin.post("/v1/cases", {"title": "Refused sign-ins", "alerts": [alert_id]})
    assert made.status == 201, made.data()
    app.services["sysindex"].drain_outbox()
    app.services["sysindex"].flush()
    return {"alert": alert_id, "case": made.json_body()["id"]}


def client_of(app, role):
    return Client(transport=LocalTransport(app, authenticate=True),
                  api_key=key_for(app, role, role + "-script"), env={})


def missing(call, *arguments, **named):
    with pytest.raises(ApiError) as refused:
        call(*arguments, **named)
    assert refused.value.status == 404 and WHO not in str(refused.value)


def test_a_key_without_the_permission(app, world):
    client = client_of(app, "triage")
    assert list(client.alerts.iter()) == [] and client.alerts.list()["total"] == 0
    missing(client.alerts.get, world["alert"])
    missing(client.alerts.acknowledge, world["alert"])
    missing(client.alerts.close, world["alert"], verdict="false_positive")
    assert app.store.get("alerts", world["alert"]).body["status"] == "open"
    assert client.alerts.metrics()["totals"]["opened"] == 0
    assert list(client.cases.iter()) == []
    missing(client.cases.get, world["case"])
    missing(client.cases.add_note, world["case"], "hello")
    assert client.rules.get(RULE)["hits_7d"] == 0
    assert [(item["rule_id"], item["alerts"]) for item in client.health.rules()["items"]] \
        == [(RULE, 0)]
    assert client.entities.get("user", WHO)["alerts"] == []
    assert sum(client.home()["alerts"]["open"].values()) == 0
    assert list(client.query_iter("_index=_detections", start="-7d")) == []
    assert list(client.query_iter("_index=_detections | stats count() as n by rule_id",
                                  start="-7d")) == []


def test_a_key_with_the_permission(app, world):
    """The control: everything the other key is not given is there."""
    client = client_of(app, "auditor")
    assert [alert["id"] for alert in client.alerts.iter()] == [world["alert"]]
    assert WHO in client.alerts.get(world["alert"])["title"]
    assert client.alerts.metrics()["totals"]["opened"] == 1
    assert [case["id"] for case in client.cases.iter()] == [world["case"]]
    assert client.rules.get(RULE)["hits_7d"] == 1
    assert [(item["rule_id"], item["alerts"]) for item in client.health.rules()["items"]] \
        == [(RULE, 1)]
    assert [alert["id"] for alert in client.entities.get("user", WHO)["alerts"]] \
        == [world["alert"]]
    assert sum(client.home()["alerts"]["open"].values()) == 1
    found = list(client.query_iter("_index=_detections", start="-7d"))
    assert [row["rule_id"] for row in found] == [RULE]
    assert client.alerts.acknowledge(world["alert"])["status"] == "acknowledged"


def test_a_script_that_runs_on_the_server_itself_is_given_everything(app, world):
    """`LocalTransport(app)` acts as the system: nothing is hidden from it."""
    client = Client(transport=LocalTransport(app), env={})
    assert [alert["id"] for alert in client.alerts.iter()] == [world["alert"]]
    assert [case["id"] for case in client.cases.iter()] == [world["case"]]
    assert client.rules.get(RULE)["hits_7d"] == 1
