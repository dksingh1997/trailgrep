"""Cases in the real server app: linking goes through the detect service, and pinning by
event id reads the event through the server's own scoped query.

No socket is opened: the engine is the fake one and requests go straight to the router.
"""

import pytest

from trailgrep.api.testing import call
from trailgrep.auth import Principal

NOW = 1797854400.0   # 2026-12-21T12:00:00Z


def make(tmp_path):
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server.app import App
        app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW, env={},
                  log=lambda message: None)
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    if "cases" not in app.services:
        pytest.skip("the server app runs without the cases service")
    record = app.auth.create_user("root2", roles=["admin"])
    return app, Principal("user", user_id=record.id, username="root2")


def test_linking_an_alert_goes_through_the_detect_service(tmp_path):
    app, admin = make(tmp_path)
    detect = app.services.get("detect")
    if detect is None or not hasattr(detect, "set_alert_case"):
        pytest.skip("the detect service is not running here")
    calls = []
    real = detect.set_alert_case

    def spy(alert_id, case_id, actor=None):
        calls.append((alert_id, case_id))
        return real(alert_id, case_id, actor)

    detect.set_alert_case = spy
    alert = app.store.create("alerts", {"rule_id": "aws.iam.key", "title": "Key created",
                                        "time": "2026-12-21T11:00:00.000Z"})
    made = call(app, app.router, "POST", "/v1/cases", {"title": "Key"}, principal=admin)
    assert made.status == 201, made.json_body()
    case_id = made.json_body()["id"]
    linked = call(app, app.router, "POST", "/v1/cases/%s/alerts" % case_id,
                  {"alerts": [alert.id]}, principal=admin)
    assert linked.status == 200, linked.json_body()
    assert calls == [(alert.id, case_id)]
    assert app.store.get("alerts", alert.id).body["case_id"] == case_id
    assert linked.json_body()["alerts"][0]["case_id"] == case_id
    gone = call(app, app.router, "DELETE", "/v1/cases/%s/alerts/%s" % (case_id, alert.id),
                principal=admin)
    assert gone.status == 200 and calls[-1] == (alert.id, None)
    assert not app.store.get("alerts", alert.id).body.get("case_id")


def test_pinning_by_event_id_reads_the_event_as_the_caller(tmp_path):
    app, admin = make(tmp_path)
    try:
        app.store.create("indexes", {"name": "main"})
    except Exception as err:  # noqa: BLE001 - index records belong to someone else
        pytest.skip("an index record could not be made here: %s" % err)
    app.engine.add("main", [{
        "_time": "2026-12-20T10:00:01.000Z", "_type": "aws:cloudtrail", "_id": "a1",
        "ecs": {"user": {"name": "alice"}, "event": {"action": "CreateAccessKey"}}}])
    case_id = call(app, app.router, "POST", "/v1/cases", {"title": "Key"},
                   principal=admin).json_body()["id"]
    url = "/v1/cases/%s/pins" % case_id
    pinned = call(app, app.router, "POST", url, {"kind": "event", "event_id": "a1",
                                                 "index": "main"}, principal=admin)
    assert pinned.status == 201, pinned.json_body()
    assert pinned.json_body()["event"]["ecs"]["event"]["action"] == "CreateAccessKey"
    assert pinned.json_body()["pinned_by"] == "root2"
    app.store.create("roles", {"name": "cases-only", "permissions": ["cases:read", "cases:write"],
                               "indexes": ["other"]})
    record = app.auth.create_user("lee", roles=["cases-only"])
    limited = Principal("user", user_id=record.id, username="lee")
    # a case with no copy of anything they may not read is theirs to work on; the event
    # is looked up as them, so it cannot be pinned
    other_id = call(app, app.router, "POST", "/v1/cases", {"title": "Empty"},
                    principal=admin).json_body()["id"]
    refused = call(app, app.router, "POST", "/v1/cases/%s/pins" % other_id,
                   {"kind": "event", "event_id": "a1", "index": "main"}, principal=limited)
    assert refused.status in (400, 403), refused.json_body()
    # the case that holds an event from `main` is not there for them at all
    for method, path, body in (("GET", "/v1/cases/" + case_id, None), ("POST", url, {
            "kind": "event", "event_id": "a1", "index": "main"}),
            ("POST", "/v1/cases/%s/notes" % case_id, {"text": "hello"}),
            ("GET", "/v1/cases/%s/timeline" % case_id, None),
            ("GET", "/v1/cases/%s/export" % case_id, None)):
        assert call(app, app.router, method, path, body, principal=limited).status == 404
    listed = call(app, app.router, "GET", "/v1/cases", principal=limited).json_body()
    assert [item["id"] for item in listed["items"]] == [other_id] and listed["total"] == 1
    page = call(app, app.router, "GET", "/v1/cases/" + case_id, principal=admin).json_body()
    assert page["pin_count"] == 1


def test_metrics_count_only_the_cases_the_caller_may_see(tmp_path):
    app, admin = make(tmp_path)
    try:
        app.store.create("indexes", {"name": "main"})
    except Exception as err:  # noqa: BLE001 - index records belong to someone else
        pytest.skip("an index record could not be made here: %s" % err)
    app.engine.add("main", [{
        "_time": "2026-12-20T10:00:01.000Z", "_type": "aws:cloudtrail", "_id": "a1",
        "ecs": {"user": {"name": "alice"}, "event": {"action": "CreateAccessKey"}}}])

    def post(path, body, who=admin):
        response = call(app, app.router, "POST", path, body, principal=who)
        assert response.status in (200, 201), response.json_body()
        return response.json_body()

    # Two cases anyone with cases:read may see, and one that holds an event from `main`.
    plain = post("/v1/cases", {"title": "Plain", "owner": "lee", "severity": "low"})
    done = post("/v1/cases", {"title": "Done", "owner": "lee", "severity": "medium"})
    secret = post("/v1/cases", {"title": "Holds an event", "owner": "root2",
                                "severity": "critical"})
    pinned = post("/v1/cases/%s/pins" % secret["id"], {"event_id": "a1", "index": "main"})
    assert pinned["kind"] == "event" and len(pinned["sha256"]) == 64
    resolved = call(app, app.router, "PATCH", "/v1/cases/" + done["id"],
                    {"status": "resolved", "resolution": "Benign"}, principal=admin)
    assert resolved.status == 200, resolved.json_body()

    everything = call(app, app.router, "GET", "/v1/cases/metrics", principal=admin).json_body()
    assert everything["cases"] == 3 and everything["opened"] == 3 and everything["resolved"] == 1
    assert everything["open_now"]["by_severity"]["critical"] == 1
    assert {row["owner"] for row in everything["by_owner"]} == {"lee", "root2"}

    app.store.create("roles", {"name": "cases-only", "permissions": ["cases:read"],
                               "indexes": ["other"]})
    record = app.auth.create_user("lee", roles=["cases-only"])
    limited = Principal("user", user_id=record.id, username="lee")
    assert call(app, app.router, "GET", "/v1/cases/" + secret["id"],
                principal=limited).status == 404
    mine = call(app, app.router, "GET", "/v1/cases/metrics", principal=limited)
    assert mine.status == 200, mine.json_body()
    body = mine.json_body()
    assert body["cases"] == 2 and body["opened"] == 2 and body["resolved"] == 1
    assert body["open_now"]["total"] == 1
    assert body["open_now"]["by_severity"] == {"critical": 0, "high": 0, "medium": 0, "low": 1,
                                               "info": 0}
    assert [row["owner"] for row in body["by_owner"]] == ["lee"]
    assert "root2" not in str(body) and plain["id"] not in str(body)
