"""Capture what the real case handlers answer.

    /usr/bin/python3 tests/web/payloads/cases/capture.py

A `FakeApp` with the detection and case services: a rule raises a few alerts, a case is
opened over them, and each handler the Cases pages use is called once. The answers are
written next to this file; the page tests load them. No socket, synthetic data only.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "tests", "detect"))

import yaml  # noqa: E402

from detect_fixtures import SPEC_RULE, T0, Transport, key_event  # noqa: E402

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import cases, detections  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.auth import Principal  # noqa: E402
from trailgrep.cases import service as case_service  # noqa: E402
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


def main():
    import tempfile
    clock = Clock()
    app = FakeApp(tempfile.mkdtemp(prefix="trailgrep-capture-"), now=clock)
    detect = detect_service.DetectService(app, transport=Transport(), sleep=lambda seconds: None, lag=0)
    app.services["detect"] = detect
    app.services["cases"] = case_service.create(app)
    router = Router()
    detections.register(router)
    cases.register(router)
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

    rule = yaml.safe_load(SPEC_RULE)
    rule["sinks"] = []
    ask("POST", "/v1/rules", rule, role="admin", status=201)
    clock.time = T0 + 700
    for number, actor in enumerate(("alice", "bob", "carol", "dave")):
        detect.observe(key_event(650 + number, actor=actor, _id="k%d" % number, ip="198.51.100.%d" % (number + 4)))
    detect.tick(T0 + 720)
    detect.drain()
    clock.time = T0 + 900
    alerts = ask("GET", "/v1/alerts")["items"]
    by_actor = dict((item["group_value"].rsplit("/", 1)[-1], item["id"]) for item in alerts)

    save("cases_empty", ask("GET", "/v1/cases"))
    made = ask("POST", "/v1/cases", {"title": "Access keys created for deploy-bot", "severity": "high",
                                     "owner": "analyst-user", "tags": ["aws", "iam"],
                                     "description": "Several people created keys for the deploy user within a minute.",
                                     "alerts": [by_actor["alice"]]}, status=201)
    save("case_created", made)
    case_id = made["id"]
    url = "/v1/cases/" + case_id

    clock.time = T0 + 1000
    save("case_alerts_linked", ask("POST", url + "/alerts", {"alerts": [by_actor["bob"]]}))
    clock.time = T0 + 1100
    note = ask("POST", url + "/notes", {"text": "Both keys were made from the office address. Checking with the platform team."}, status=201)
    save("note_added", note)
    clock.time = T0 + 1200
    task = ask("POST", url + "/tasks", {"text": "Confirm the rotation ticket", "assignee": "analyst-user"}, status=201)
    save("task_added", task)
    ask("POST", url + "/tasks", {"text": "Revoke the keys if nobody owns them"}, status=201)
    clock.time = T0 + 1300
    save("task_done", ask("PATCH", url + "/tasks/" + task["id"], {"done": True}))
    clock.time = T0 + 1400
    pin = ask("POST", url + "/pins", {"kind": "event", "note": "The first key.",
                                      "event": key_event(650, actor="alice", _id="k0"),
                                      "origin": {"index": "main", "event_id": "k0"}}, status=201)
    save("pin_added", pin)
    save("pin_query_added", ask("POST", url + "/pins", {"kind": "query", "query": "eventName=CreateAccessKey requestParameters.userName=deploy-bot",
                                                        "start": "-24h", "end": "now", "note": "Every key made for the deploy user."}, status=201))
    clock.time = T0 + 1500
    save("case_in_progress", ask("PATCH", url, {"status": "in_progress"}))
    save("note_edited", ask("PATCH", url + "/notes/" + note["id"], {"text": "Both keys were made from the office address. The platform team confirmed a rotation."}))

    page = ask("GET", url)
    save("case", page)
    save("case_as_reader", ask("GET", url, role="reader"))
    save("timeline", ask("GET", url + "/timeline"))
    save("suggestions", ask("GET", url + "/suggestions?window=24h"))
    save("export_markdown", ask("GET", url + "/export?format=markdown"))
    save("export_json", ask("GET", url + "/export?format=json"))

    # A second, smaller case, so the list has two rows and a merge has a source.
    other = ask("POST", "/v1/cases", {"title": "Key created by carol", "severity": "medium",
                                      "alerts": [by_actor["carol"]]}, status=201)
    save("cases", ask("GET", "/v1/cases"))
    save("cases_open", ask("GET", "/v1/cases?status=open"))
    save("cases_none", ask("GET", "/v1/cases?status=resolved"))

    # Refusals.
    save("case_not_found", ask("GET", "/v1/cases/case_missing", status=404))
    save("cases_forbidden", ask("GET", "/v1/cases", role="ingest", status=403))
    save("case_change_forbidden", ask("PATCH", url, {"status": "resolved"}, role="reader", status=403))
    save("case_invalid", ask("POST", "/v1/cases", {"severity": "high"}, status=400))
    save("case_change_invalid", ask("PATCH", url, {"status": "finished"}, status=400))
    save("note_invalid", ask("POST", url + "/notes", {"text": "  "}, status=400))
    stale = call(app, router, "PATCH", url, {"owner": "bob", "version": 1}, principal=user("analyst"))
    save("case_conflict", stale.json_body())
    taken = call(app, router, "POST", "/v1/cases/%s/alerts" % other["id"], {"alerts": [by_actor["alice"]]},
                 principal=user("analyst"))
    save("alert_in_another_case", taken.json_body())

    # The end of an investigation.
    clock.time = T0 + 2000
    save("alert_unlinked", ask("DELETE", url + "/alerts/" + by_actor["bob"]))
    save("pin_deleted", ask("DELETE", url + "/pins/" + pin["id"]))
    save("case_merged", ask("POST", url + "/merge", {"source": other["id"]}))
    clock.time = T0 + 2100
    save("case_resolved", ask("PATCH", url, {"status": "resolved", "resolution": "benign"}))
    save("case_deleted", ask("DELETE", "/v1/cases/" + ask("POST", "/v1/cases", {"title": "Opened by mistake"}, status=201)["id"]))
    save("alert_in_case", ask("GET", "/v1/alerts/" + by_actor["alice"]))
    save("_meta", {"now": iso(clock.time), "case_id": case_id, "alerts": by_actor,
                   "note_id": note["id"], "task_id": task["id"], "pin_id": pin["id"]})
    print("captured into %s" % HERE)


if __name__ == "__main__":
    main()
