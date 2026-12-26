"""From an event to a delivery, on the real server app.

One event goes into the detection service of `trailgrep.server.app.App`; the rule raises an
alert; the respond timer starts the matching playbook as the system; its low-risk steps
run (a note on the alert, a message through a sink); the high-risk webhook waits for a
person and is sent after approval. The engine is the fake one and every request goes to
the recording transport: no socket is opened.
"""

import json

import pytest

from trailgrep.api.testing import call
from respond_helpers import NOW, Clock, Wire, person

RULE = """
id: aws.iam.access-key-created-for-another-user
name: IAM access key created for another user
description: A principal created an access key for a different IAM user.
severity: high
status: active
query: |
  _type=aws:cloudtrail eventName=CreateAccessKey not errorCode:*
  | where `userIdentity.userName` != `requestParameters.userName`
window: 5m
every: 1m
group_by: [userIdentity.arn]
dedup: 1h
tags: [attack.persistence, attack.t1098.001]
sinks: []
alert:
  title: "Access key created for {{ requestParameters.userName }} by {{ userIdentity.arn }}"
"""

PLAYBOOK = {
    "name": "New access key for another user",
    "trigger": "alert",
    "match": {"severity": ["high", "critical"], "rule_id": ["aws.iam.*"],
              "tags": ["attack.persistence"], "source_type": ["aws:*"]},
    "steps": [
        {"id": "note", "action": "add_alert_note",
         "params": {"note": "Playbook {{ playbook.name }} started for {{ alert.group_value }}"}},
        {"id": "tell", "action": "notify",
         "params": {"sink": "soc-webhook", "title": "{{ alert.rule_name }}",
                    "message": "{{ alert.title }} ({{ alert.severity }}, {{ alert.source_type }})"
                               " {{ alert.url }}"}},
        {"id": "ticket", "action": "webhook",
         "params": {"url": "https://soar.example.com/hooks/contain?rule={{ alert.rule_id }}",
                    "json": {"who": "{{ alert.group_value }}", "field": "{{ alert.group_field }}",
                             "run": "{{ run.id }}"}}},
    ],
}


def event(when, actor="alice", target="deploy-bot"):
    from trailgrep.detect.alerting import iso
    return {"_time": iso(when), "_type": "aws:cloudtrail", "eventName": "CreateAccessKey",
            "userIdentity": {"arn": "arn:aws:iam::111122223333:user/%s" % actor,
                             "userName": actor},
            "requestParameters": {"userName": target}, "sourceIPAddress": "198.51.100.4"}


@pytest.fixture
def server(tmp_path):
    # The real app, on purpose: when it cannot be built this test fails, it is not skipped.
    from trailgrep.detect.rules import parse_rule_text, storage_doc
    from trailgrep.detect.service import DetectService
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.respond.service import RespondService
    from trailgrep.server.app import App
    from trailgrep.sinks import get_sink_type
    clock = Clock()
    app = App({"data_dir": str(tmp_path), "public_url": "https://trailgrep.example.com"},
              engine=FakeEngine(), clock=clock,
              env={"TRAILGREP_SECRET_KEY": "test-secret-key-for-respond-0002"},
              service_modules=[], route_modules=["playbooks"], log=lambda message: None)
    wire = Wire()
    try:
        rule = parse_rule_text(RULE)
        app.store.create("rules", storage_doc(rule), id=rule.id)
        config = dict(get_sink_type("webhook").example_config(),
                      url="https://hooks.example.com/soc")
        app.store.create("sinks", {"name": "soc-webhook", "type": "webhook", "config": config})
        app.services["detect"] = DetectService(app, transport=wire, sleep=lambda seconds: None)
        app.services["respond"] = RespondService(app, transport=wire, sleep=wire.sleeps.append)
        yield app, clock, wire
    finally:
        app.close()


def sent_to(wire, host):
    return [request for request in wire.requests if host in request.url]


def test_an_event_becomes_an_alert_that_starts_a_playbook_up_to_the_delivery(server):
    app, clock, wire = server
    detect, respond = app.services["detect"], app.services["respond"]
    dana, erin = person(app, "dana", "admin"), person(app, "erin", "admin")
    made = call(app, app.router, "POST", "/v1/playbooks", PLAYBOOK, principal=dana)
    assert made.status == 201, made.json_body()
    playbook_id = made.json_body()["id"]

    # 1. An event arrives and the rule raises an alert. No playbook has run yet.
    clock.now = NOW + 700
    assert detect.observe(event(NOW + 610)) == 1
    found = detect.tick(NOW + 720)
    assert [detection["rule_id"] for detection in found] == [
        "aws.iam.access-key-created-for-another-user"]
    alerts = app.store.list_all("alerts")
    assert len(alerts) == 1 and alerts[0].body["status"] == "open"
    alert_id = alerts[0].id
    assert app.store.count("playbook_runs") == 0 and wire.requests == []

    # 2. The respond timer starts the playbook for it, once, as the system.
    clock.now = NOW + 730
    assert respond.tick() == {"recovered": 0, "started": 1, "held": 0, "expired": 0}
    assert respond.tick()["started"] == 0
    runs = call(app, app.router, "GET", "/v1/playbook-runs?alert_id=%s" % alert_id,
                principal=dana).json_body()
    assert runs["total"] == 1
    run = call(app, app.router, "GET", "/v1/playbook-runs/%s" % runs["items"][0]["id"],
               principal=dana).json_body()
    assert run["playbook_id"] == playbook_id and run["trigger"] == "alert"
    assert run["requested_by"] == "system" and run["status"] == "pending_approval"

    # 3. The low-risk steps ran; the high-risk one waits.
    assert [(step["step"], step["risk"], step["status"]) for step in run["steps"]] == [
        ("note", "low", "succeeded"), ("tell", "low", "succeeded"),
        ("ticket", "high", "awaiting_approval")]
    notes = app.store.get("alerts", alert_id).body["notes"]
    assert [note["text"] for note in notes] == [
        "Playbook New access key for another user started for "
        "arn:aws:iam::111122223333:user/alice"]

    # 4. The sink received the notify step, and nothing went to the webhook's host.
    delivered = sent_to(wire, "hooks.example.com")
    assert len(delivered) == 1 and delivered[0].method == "POST"
    text = bytes(delivered[0].body).decode("utf-8")
    assert "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice" in text
    assert "(high, aws:cloudtrail)" in text
    assert "https://trailgrep.example.com/alerts/%s" % alert_id in text
    # the link the sink shows leads to the alert, not to an id made up for the message
    assert json.loads(text)["trailgrep"]["alert_url"] == \
        "https://trailgrep.example.com/alerts/%s" % alert_id
    assert sent_to(wire, "soar.example.com") == []
    planned = run["steps"][2]["requests"][0]
    assert planned["sent"] is False and planned["url"] == (
        "https://soar.example.com/hooks/contain?rule=aws.iam.access-key-created-for-another-user")

    # 5. A person approves; only then is the webhook sent, with the alert's values.
    approve = "/v1/playbook-runs/%s/approve" % run["id"]
    done = call(app, app.router, "POST", approve, {"comment": "confirmed"}, principal=erin)
    assert done.status == 200 and done.json_body()["status"] == "succeeded"
    hooks = sent_to(wire, "soar.example.com")
    assert len(hooks) == 1 and len(sent_to(wire, "hooks.example.com")) == 1
    assert json.loads(bytes(hooks[0].body).decode("utf-8")) == {
        "who": "arn:aws:iam::111122223333:user/alice", "field": "userIdentity.arn",
        "run": run["id"]}

    # 6. The audit trail holds the whole chain, and names the system as the requester.
    events = app.store.drain_audit(500)
    actions = [item.get("action") for item in events]
    for wanted in ("playbook.create", "playbook_run.request", "playbook_run.step",
                   "playbook_run.pending_approval", "playbook_run.approve",
                   "playbook_run.finish"):
        assert wanted in actions, actions


def test_alerts_that_miss_one_condition_start_nothing(server):
    app, clock, wire = server
    detect, respond = app.services["detect"], app.services["respond"]
    dana = person(app, "dana", "admin")
    for number, match in enumerate((
            {"severity": ["critical"]}, {"rule_id": ["okta.*"]}, {"tags": ["attack.impact"]},
            {"source_type": ["okta:*"]},
            {"severity": ["high"], "source_type": ["aws:cloudtrail"], "tags": ["attack.t9999"]})):
        body = dict(PLAYBOOK, name="Miss %d" % number, match=match)
        assert call(app, app.router, "POST", "/v1/playbooks", body, principal=dana).status == 201
    clock.now = NOW + 700
    detect.observe(event(NOW + 610))
    detect.tick(NOW + 720)
    assert app.store.count("alerts") == 1
    clock.now = NOW + 730
    assert respond.tick()["started"] == 0 and app.store.count("playbook_runs") == 0
    hit = dict(PLAYBOOK, name="Hit", match={"source_type": ["aws:cloudtrail"]})
    call(app, app.router, "POST", "/v1/playbooks", hit, principal=dana)
    # Saved after the alert was raised: the alert is backlog for this playbook.
    assert respond.tick()["started"] == 0
    clock.now = NOW + 800
    detect.observe(event(NOW + 760, actor="bob"))
    detect.tick(NOW + 820)
    clock.now = NOW + 830
    assert respond.tick()["started"] == 1
    assert app.store.list_all("playbook_runs")[0].body["playbook_name"] == "Hit"
