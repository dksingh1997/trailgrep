"""Capture what the real alert and AI analyst handlers answer.

    /usr/bin/python3 tests/web/payloads/alerts/capture.py

A `FakeApp` with the detection service: one rule raises six alerts, and each handler
the Alerts pages use is called once. The AI analyst routes run against the scripted
stand-in from `tests/agent/agent_fakes.py`, so no model is called and nothing leaves
the process. The answers are written next to this file; the page tests load them.
"""

import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "tests", "detect"))
sys.path.insert(0, os.path.join(ROOT, "tests", "agent"))

import yaml  # noqa: E402

from detect_fixtures import SPEC_RULE, T0, Transport, key_event  # noqa: E402

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import agent as agent_routes  # noqa: E402
from trailgrep.api.routes import detections  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.auth import Principal  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402


class Clock(object):
    def __init__(self):
        self.time = float(T0)

    def __call__(self):
        return self.time


def save(name, body):
    with open(os.path.join(HERE, name + ".json"), "w") as handle:
        json.dump(body, handle, indent=1, sort_keys=True)
        handle.write("\n")


def alerts():
    clock = Clock()
    app = FakeApp(tempfile.mkdtemp(prefix="trailgrep-capture-"), now=clock)
    service = detect_service.DetectService(app, transport=Transport(), sleep=lambda seconds: None, lag=0)
    app.services["detect"] = service
    router = Router()
    detections.register(router)
    agent_routes.register(router)
    users = {}

    def user(role):
        if role not in users:
            record = app.auth.create_user("%s-user" % role, roles=[role])
            users[role] = Principal("user", user_id=record.id, username="%s-user" % role)
        return users[role]

    def ask(method, url, body=None, role="analyst", status=None):
        response = call(app, router, method, url, body, principal=user(role))
        found = response.json_body()
        if status is not None:
            assert response.status == status, (method, url, response.status, found)
        else:
            assert response.status < 300, (method, url, response.status, found)
        return found

    save("alerts_empty", ask("GET", "/v1/alerts"))
    rule = yaml.safe_load(SPEC_RULE)
    rule["sinks"] = []
    ask("POST", "/v1/rules", rule, role="admin", status=201)

    # Five people make keys for someone else; one of them does it again later.
    clock.time = T0 + 700
    for number, actor in enumerate(("alice", "bob", "carol", "dave", "erin")):
        service.observe(key_event(650 + number, actor=actor, _id="k%d" % number,
                                  ip="198.51.100.%d" % (number + 4)))
    service.tick(T0 + 720)
    service.drain()
    clock.time = T0 + 4400
    service.observe(key_event(4350, actor="alice", _id="k9"))
    service.tick(T0 + 4380)
    service.drain()
    clock.time = T0 + 4500

    listed = ask("GET", "/v1/alerts")
    save("alerts", listed)
    page1 = ask("GET", "/v1/alerts?limit=4")
    save("alerts_page1", page1)
    save("alerts_page2", ask("GET", "/v1/alerts?limit=4&cursor=" + page1["next"]))
    ids = [item["id"] for item in listed["items"]]
    by_actor = dict((item["group_value"].rsplit("/", 1)[-1], item["id"]) for item in reversed(listed["items"]))
    of_alice = [item["id"] for item in listed["items"] if item["group_value"].endswith("/alice")]
    later_alice, first_alice = of_alice[0], of_alice[-1]
    save("alert", ask("GET", "/v1/alerts/" + later_alice, role="reader"))
    save("alert_not_found", ask("GET", "/v1/alerts/alr_missing", status=404))
    save("alerts_forbidden", ask("GET", "/v1/alerts", role="ingest", status=403))
    save("alerts_bad_time", ask("GET", "/v1/alerts?start=whenever", status=400))

    clock.time = T0 + 4600
    save("alert_acknowledged", ask("PATCH", "/v1/alerts/" + first_alice, {"action": "acknowledge"}))
    clock.time = T0 + 4700
    save("alert_noted", ask("PATCH", "/v1/alerts/" + first_alice,
                            {"assignee": "analyst-user", "note": "Looking at it."}))
    clock.time = T0 + 4800
    save("alert_closed", ask("PATCH", "/v1/alerts/" + first_alice,
                             {"status": "closed", "verdict": "false_positive", "note": "The deploy pipeline."}))
    save("alert_change_invalid", ask("PATCH", "/v1/alerts/" + later_alice, {"verdict": "meh"}, status=400))
    save("alert_change_forbidden", ask("PATCH", "/v1/alerts/" + later_alice, {"status": "closed"},
                                       role="reader", status=403))
    save("alerts_bulk", ask("PATCH", "/v1/alerts", {"ids": [by_actor["bob"], by_actor["carol"], "alr_missing"],
                                                    "status": "closed", "verdict": "benign",
                                                    "note": "A planned key rotation."}))
    save("alerts_bulk_assign", ask("PATCH", "/v1/alerts", {"ids": [by_actor["dave"]], "assignee": "analyst-user"}))
    save("alerts_bulk_invalid", ask("PATCH", "/v1/alerts", {"ids": ids, "status": "gone"}, status=400))
    save("alerts_after", ask("GET", "/v1/alerts"))
    save("alerts_open", ask("GET", "/v1/alerts?status=open"))
    save("alerts_none", ask("GET", "/v1/alerts?severity=low"))
    save("alert_after", ask("GET", "/v1/alerts/" + first_alice))

    # The analyst is not configured in this app: status says why, a run answers 503.
    save("agent_status_off", ask("GET", "/v1/agent/status", role="admin"))
    off = call(app, router, "POST", "/v1/agent/triage/" + later_alice, None, principal=user("admin"))
    save("agent_not_configured", off.json_body())
    save("agent_forbidden", ask("GET", "/v1/agent/status", role="reader", status=403))
    save("_meta", {"now": iso(clock.time), "rule_id": rule["id"], "first_alice": first_alice,
                   "later_alice": later_alice, "by_actor": by_actor})


def analyst():
    """A triage run with a scripted model: the shape of a run, with nothing sent anywhere."""
    from agent_fakes import VERDICT, calls, final, setup, tool_use
    script = [calls(tool_use("get_alert", {"id": "ALERT"})),
              calls(tool_use("run_query", {"query": "eventName=CreateAccessKey", "start": "-2h"})),
              final(dict(VERDICT, findings=[{"finding": "The key was created for another user.", "tool_calls": [2]}]))]
    app, _service, _client, request, alert_id = setup(script)
    router = Router()
    agent_routes.register(router)

    def send(method, url, body=None):
        return call(app, router, method, url, json_body=body, principal=request.principal, access=request.access)

    save("agent_status_on", send("GET", "/v1/agent/status").json_body())
    run = send("POST", "/v1/agent/triage/%s" % alert_id)
    assert run.status == 200, run.json_body()
    save("agent_triage", run.json_body())
    save("agent_runs", send("GET", "/v1/agent/runs?alert_id=%s" % alert_id).json_body())
    save("agent_triage_missing", send("POST", "/v1/agent/triage/alr_missing").json_body())


def main():
    alerts()
    analyst()
    print("captured into %s" % HERE)


if __name__ == "__main__":
    main()
