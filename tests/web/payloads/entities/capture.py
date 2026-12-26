"""Capture what the real entity handlers answer.

    /usr/bin/python3 tests/web/payloads/entities/capture.py

A `FakeApp` with the entity and case services and a handful of synthetic events from
three sources. Each handler the Entities pages use is called once and its answer is
written next to this file; the page tests load them. No socket.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import cases, entities  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.auth import Principal  # noqa: E402
from trailgrep.cases import service as case_service  # noqa: E402
from trailgrep.entities import service as entity_service  # noqa: E402

NOW = 1797854400.0   # 2026-12-21T12:00:00Z


def save(name, body):
    with open(os.path.join(HERE, name + ".json"), "w") as handle:
        json.dump(body, handle, indent=1, sort_keys=True)
        handle.write("\n")


def events():
    out = []
    for hour in range(18):
        out.append({"_time": "2026-12-20T%02d:10:00.000Z" % (hour + 2), "_type": "aws:cloudtrail",
                    "_id": "ct-%02d" % hour, "_index": "main",
                    "eventName": "GetObject" if hour % 3 else "CreateAccessKey",
                    "ecs": {"user": {"name": "alice", "email": "alice@example.com"},
                            "source": {"ip": "198.51.100.7" if hour % 2 else "203.0.113.9"},
                            "host": {"name": "build-01"} if hour % 4 == 0 else {},
                            "event": {"action": "GetObject" if hour % 3 else "CreateAccessKey",
                                      "outcome": "success"}}})
    for hour in range(6):
        out.append({"_time": "2026-12-21T%02d:30:00.000Z" % (hour + 3), "_type": "okta:system",
                    "_id": "ok-%02d" % hour, "_index": "main",
                    "ecs": {"user": {"name": "alice"}, "source": {"ip": "198.51.100.7"},
                            "event": {"action": "user.session.start",
                                      "outcome": "failure" if hour == 2 else "success"}}})
    out.append({"_time": "2026-12-21T09:00:00.000Z", "_type": "github:audit", "_id": "gh-01", "_index": "main",
                "ecs": {"user": {"name": "bob"}, "source": {"ip": "203.0.113.9"},
                        "event": {"action": "repo.download_zip", "outcome": "success"}}})
    return out


def main():
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", events())
    app.services["cases"] = case_service.create(app)
    app.services["entities"] = entity_service.create(app)
    router = Router()
    entities.register(router)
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

    alert = app.store.create("alerts", {
        "rule_id": "okta.signin.failures", "rule_name": "Repeated sign-in failures",
        "title": "Sign-in failures for alice", "severity": "medium", "status": "open",
        "time": "2026-12-21T05:31:00.000Z", "group": {"ecs.user.name": "alice"}})
    app.store.create("alerts", {
        "rule_id": "aws.iam.key", "rule_name": "Access key created", "title": "Key created from 198.51.100.7",
        "severity": "high", "status": "closed", "resolution": "benign",
        "time": "2026-12-20T08:11:00.000Z", "group": {"ecs.source.ip": "198.51.100.7"}})
    ask("POST", "/v1/cases", {"title": "Sign-in failures for alice", "severity": "medium",
                              "alerts": [alert.id]}, status=201)

    save("search", ask("GET", "/v1/entities"))
    save("search_users", ask("GET", "/v1/entities?kind=user"))
    save("search_ip", ask("GET", "/v1/entities?kind=ip&q=198.51"))
    save("search_none", ask("GET", "/v1/entities?q=nobody-by-this-name"))
    save("search_invalid", ask("GET", "/v1/entities?kind=planet", status=400))
    save("search_forbidden", ask("GET", "/v1/entities", role="ingest", status=403))
    save("resolve_ip", ask("GET", "/v1/entities/resolve?q=198.51.100.7"))
    save("resolve_domain", ask("GET", "/v1/entities/resolve?q=web.example.com"))
    save("resolve_nothing", ask("GET", "/v1/entities/resolve?q="))

    save("entity_updated", ask("PATCH", "/v1/entities/user/alice", {"tags": ["finance"], "watched": True}))
    save("note_added", ask("POST", "/v1/entities/user/alice/notes",
                           {"text": "Works in finance; travels often."}, status=201))
    save("entity", ask("GET", "/v1/entities/user/alice"))
    save("entity_as_reader", ask("GET", "/v1/entities/user/alice", role="reader"))
    save("entity_ip", ask("GET", "/v1/entities/ip/198.51.100.7"))
    save("entity_unseen", ask("GET", "/v1/entities/user/nobody"))
    save("entity_invalid", ask("GET", "/v1/entities/planet/mars", status=400))
    save("timeline", ask("GET", "/v1/entities/user/alice/timeline?limit=10"))
    first = ask("GET", "/v1/entities/user/alice/timeline?limit=10")
    if first.get("next"):
        save("timeline_page2", ask("GET", "/v1/entities/user/alice/timeline?limit=10&cursor=" + first["next"]))
    save("timeline_empty", ask("GET", "/v1/entities/user/nobody/timeline"))
    save("watchlist", ask("GET", "/v1/entities?watched=true"))
    save("watchlist_forbidden", call(app, router, "GET", "/v1/entities?watched=true",
                                     principal=user("ingest")).json_body())
    save("update_forbidden", ask("PATCH", "/v1/entities/user/alice", {"watched": False}, role="reader", status=403))
    save("note_invalid", ask("POST", "/v1/entities/user/alice/notes", {"text": " "}, status=400))
    print("captured into %s" % HERE)


if __name__ == "__main__":
    main()
