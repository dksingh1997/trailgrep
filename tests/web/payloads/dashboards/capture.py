"""Capture what the real dashboard handlers answer.

    /usr/bin/python3 tests/web/payloads/dashboards/capture.py

A `FakeApp` with the dashboard service and twenty synthetic events. Each handler the
Dashboards pages use is called once; the answers are written next to this file and the
page tests load them. No socket.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import dashboards  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.auth import Principal  # noqa: E402
from trailgrep.dashboards import service as dashboard_service  # noqa: E402

NOW = 1797854400.0   # 2026-12-21T12:00:00Z

PANELS = [
    {"title": "API calls over time", "chart": "timechart",
     "query": "_type=aws:cloudtrail | timechart span=5m count() by eventSource", "x": 0, "y": 0, "w": 8, "h": 4},
    {"title": "Top callers", "chart": "top",
     "query": "_type=aws:cloudtrail ecs.user.name=$user | top 10 ecs.user.name", "x": 8, "y": 0, "w": 4, "h": 4},
    {"title": "Calls", "chart": "stat", "query": "_type=aws:cloudtrail | count", "x": 0, "y": 4, "w": 3, "h": 2},
    {"title": "Calls by service", "chart": "bar",
     "query": "_type=aws:cloudtrail | stats count() as calls by eventSource", "x": 3, "y": 4, "w": 5, "h": 4},
    {"title": "Latest calls", "chart": "table",
     "query": "_type=aws:cloudtrail | table _time, ecs.user.name, eventSource | head 5", "x": 8, "y": 4, "w": 4, "h": 4},
    {"title": "A panel whose query is wrong", "chart": "table", "query": "_type=aws:cloudtrail | stats count( by",
     "x": 0, "y": 8, "w": 12, "h": 3},
]


def save(name, body):
    with open(os.path.join(HERE, name + ".json"), "w") as handle:
        json.dump(body, handle, indent=1, sort_keys=True)
        handle.write("\n")


def main():
    app = FakeApp(now=lambda: NOW)
    app.services["dashboards"] = dashboard_service.create(app)
    router = Router()
    dashboards.register(router)
    app.engine.add("main", [
        {"_time": "2026-12-21T11:%02d:00.000Z" % minute, "_type": "aws:cloudtrail",
         "eventSource": "s3.amazonaws.com" if minute % 2 else "iam.amazonaws.com",
         "ecs": {"user": {"name": "u%d" % (minute % 3)},
                 "cloud": {"account": {"id": "111122223333"}}}}
        for minute in range(20)])
    users = {}

    def user(role):
        if role not in users:
            record = app.auth.create_user("%s-user" % role, roles=[role])
            users[role] = Principal("user", user_id=record.id, username="%s-user" % role)
        return users[role]

    def ask(method, url, body=None, role="admin", status=None):
        response = call(app, router, method, url, body, principal=user(role))
        found = response.json_body()
        if status is not None:
            assert response.status == status, (method, url, response.status, found)
        else:
            assert response.status < 300, (method, url, response.status, found)
        return found

    save("dashboards_empty", ask("GET", "/v1/dashboards"))
    builtins = ask("GET", "/v1/dashboards/builtin")
    save("builtins", builtins)
    name = builtins["items"][0]["name"]
    save("builtin", ask("GET", "/v1/dashboards/builtin/" + name))

    body = {"name": "AWS activity", "description": "API calls in the AWS account.", "tags": ["aws"],
            "variables": [{"name": "user", "type": "text"}], "panels": PANELS[:5]}
    made = ask("POST", "/v1/dashboards", body, status=201)
    save("dashboard_created", made)
    url = "/v1/dashboards/" + made["id"]
    save("dashboard", ask("GET", url))
    save("run", ask("POST", url + "/run", {"range": {"start": "-1h", "end": "now"}}))
    save("run_one_panel", ask("POST", url + "/run", {"panels": [made["panels"][2]["id"]], "refresh": True}))
    save("run_as_reader", ask("POST", url + "/run", {}, role="reader"))

    with_broken = dict(made, panels=made["panels"] + [PANELS[5]])
    updated = ask("PUT", url, with_broken)
    save("dashboard_updated", updated)
    save("run_with_broken_panel", ask("POST", url + "/run", {"range": {"start": "-1h", "end": "now"}}))
    save("preview", ask("POST", "/v1/dashboards/preview",
                        {"dashboard": {"name": "Draft", "panels": [PANELS[2]]}, "range": {"start": "-1h", "end": "now"}}))
    save("dashboard_patched", ask("PATCH", url, {"description": "API calls in the production account."}))
    save("cloned", ask("POST", url + "/clone", {"name": "AWS activity (copy)"}, status=201))
    save("exported", ask("GET", url + "/export"))
    save("builtin_installed", ask("POST", "/v1/dashboards/builtin/%s/install" % name, {}, status=201))
    save("dashboards", ask("GET", "/v1/dashboards"))
    save("builtins_after_install", ask("GET", "/v1/dashboards/builtin"))

    save("dashboard_invalid", ask("POST", "/v1/dashboards", {"name": "", "panels": []}, status=400))
    save("panel_invalid", ask("PUT", url, dict(updated, panels=[{"title": "", "chart": "pie", "query": ""}]), status=400))
    stale = call(app, router, "PUT", url, dict(made, version=1), principal=user("admin"))
    save("dashboard_conflict", stale.json_body())
    save("dashboard_not_found", ask("GET", "/v1/dashboards/dash_missing", status=404))
    save("dashboards_forbidden", ask("GET", "/v1/dashboards", role="ingest", status=403))
    save("dashboard_change_forbidden", ask("PUT", url, made, role="reader", status=403))
    save("preview_forbidden", call(app, router, "POST", "/v1/dashboards/preview",
                                   {"dashboard": {"name": "Draft", "panels": [PANELS[2]]}},
                                   principal=user("ingest")).json_body())
    save("dashboard_deleted", ask("DELETE", url))
    print("captured into %s" % HERE)


if __name__ == "__main__":
    main()
