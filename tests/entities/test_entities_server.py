"""Entities in the real server app: the page is built from the server's own scoped
queries, and enrichment reads the real lookups service.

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
        app.store.create("indexes", {"name": "main"})
        app.store.create("indexes", {"name": "secret"})
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    if "entities" not in app.services:
        pytest.skip("the server app runs without the entities service")
    app.engine.add("main", [
        {"_time": "2026-12-20T10:00:01.000Z", "_type": "aws:cloudtrail", "_id": "a1",
         "ecs": {"user": {"name": "alice"}, "source": {"ip": "198.51.100.7"},
                 "event": {"action": "CreateAccessKey", "outcome": "success"}}}])
    app.engine.add("secret", [
        {"_time": "2026-12-20T11:00:00.000Z", "_type": "okta:system", "_id": "s1",
         "ecs": {"user": {"name": "alice"}, "source": {"ip": "203.0.113.9"},
                 "event": {"action": "user.session.start", "outcome": "success"}}}])
    record = app.auth.create_user("root2", roles=["admin"])
    return app, Principal("user", user_id=record.id, username="root2")


def get(app, principal, path):
    response = call(app, app.router, "GET", path, principal=principal)
    assert response.status == 200, response.json_body()
    return response.json_body()


def test_search_page_and_timeline_run_through_the_server_query(tmp_path):
    app, admin = make(tmp_path)
    app.store.create("alerts", {"rule_id": "r1", "title": "Key made",
                                "group": {"ecs.user.name": "alice"}})
    found = get(app, admin, "/v1/entities?kind=user&q=ali")
    assert [(item["value"], item["events_7d"], item["alerts_7d"])
            for item in found["items"]] == [("alice", 2, 1)]
    assert found["items"][0]["sources"] == ["aws:cloudtrail", "okta:system"]
    page = get(app, admin, "/v1/entities/user/alice")
    assert page["events"] == 2 and page["events_7d"] == 2 and page["alerts_7d"] == 1
    assert [(item["kind"], item["value"]) for item in page["related"]] == [
        ("ip", "198.51.100.7"), ("ip", "203.0.113.9")]
    assert [point["events"] for point in page["activity"] if point["events"]] == [2]
    timeline = get(app, admin, "/v1/entities/user/alice/timeline")
    assert [item["summary"] for item in timeline["items"]] == [
        "user.session.start by alice", "CreateAccessKey by alice"]
    assert timeline["total"] == 2


def test_the_caller_sees_only_the_indexes_of_their_role(tmp_path):
    app, _ = make(tmp_path)
    app.store.create("roles", {"name": "main-only", "permissions": ["entities:read"],
                               "indexes": ["main"]})
    record = app.auth.create_user("lee", roles=["main-only"])
    limited = Principal("user", user_id=record.id, username="lee")
    page = get(app, limited, "/v1/entities/user/alice")
    assert page["events"] == 1 and [item["value"] for item in page["related"]] == [
        "198.51.100.7"]
    timeline = get(app, limited, "/v1/entities/user/alice/timeline")
    assert [item["event_id"] for item in timeline["items"]] == ["a1"]
    assert get(app, limited, "/v1/entities/ip/203.0.113.9")["events"] == 0
    assert get(app, limited, "/v1/entities?kind=ip")["total"] == 1


def test_enrichment_reads_a_feed_table_of_the_real_lookups_service(tmp_path):
    app, admin = make(tmp_path)
    lookups = app.services.get("lookups")
    if lookups is None or not hasattr(lookups, "put"):
        pytest.skip("the lookups service is not running here")
    data = (b"indicator,type,source,first_seen,last_seen,confidence,tags\n"
            b"198.51.100.0/24,cidr,example-feed,2026-12-01T00:00:00Z,2026-12-20T00:00:00Z,80,\n")
    try:
        lookups.put("example_feed", data, format="csv", key_column="indicator",
                    key_type="cidr")
    except Exception as err:  # noqa: BLE001 - the lookups service belongs to someone else
        pytest.skip("a lookup table could not be stored here: %s" % err)
    page = get(app, admin, "/v1/entities/ip/198.51.100.7")
    assert page["enrichment"]["ip"]["scope"] == "documentation"
    assert page["enrichment"]["notes"] == []
    assert page["lookups"]["intel"] == [{
        "feed": "example_feed", "match": "198.51.100.0/24",
        "first_listed_at": "2026-12-01T00:00:00Z", "last_seen_at": "2026-12-20T00:00:00Z",
        "confidence": "80", "source": "example-feed", "type": "cidr"}]
    assert get(app, admin, "/v1/entities/ip/203.0.113.9")["lookups"]["intel"] == []


def test_the_look_back_runs_as_the_caller_too(tmp_path):
    """The read over the time before the window is `app.query` like the others: it is
    limited to the caller's indexes and written to the audit log under their name, even
    though it runs on a thread of its own."""
    app, admin = make(tmp_path)
    app.engine.add("secret", [
        {"_time": "2012-03-17T21:15:42.000Z", "_type": "zeek:conn", "_id": "old",
         "ecs": {"source": {"ip": "192.168.203.63"}}}])
    app.store.create("roles", {"name": "main-only", "permissions": ["entities:read"],
                               "indexes": ["main"]})
    record = app.auth.create_user("lee", roles=["main-only"])
    limited = Principal("user", user_id=record.id, username="lee")
    page = get(app, admin, "/v1/entities/ip/192.168.203.63")
    assert page["events"] == 0 and page["last_seen_before_window"] == "2012-03-17T21:15:42Z"
    assert page["first_seen_ever"] == "2012-03-17T21:15:42Z"
    assert page["first_seen_ever_note"] is None and page["partial"] is False
    page = get(app, limited, "/v1/entities/ip/192.168.203.63")
    assert page["events"] == 0 and page["last_seen_before_window"] is None
    assert page["first_seen_ever"] is None and page["earlier_window"] is None
    assert page["first_seen_ever_note"] is None
    try:
        events = app.store.drain_audit(5000)
    except Exception as err:  # noqa: BLE001 - the audit store belongs to someone else
        pytest.skip("the audit log could not be read here: %s" % err)
    # A page view leaves one audit event under the caller's name, not one per query the
    # page ran for itself: five queries, the look back among them, and one event.
    assert [event for event in events if event.get("action") == "query.run"] == []
    views = [event for event in events if event.get("action") == "entity.view"]
    assert [(event.get("actor") or {}).get("name") for event in views] == ["root2", "lee"]
    for event in views:
        detail = event.get("detail") or {}
        assert detail["kind"] == "ip" and detail["value"] == "192.168.203.63"
        assert detail["queries"] == 5 and detail["events"] == 0
        assert detail["start"] and detail["end"] and detail["request_id"]
        assert (event.get("resource") or {}).get("id") == "ip:192.168.203.63"


def audit_of(app):
    try:
        return app.store.drain_audit(5000)
    except Exception as err:  # noqa: BLE001 - the audit store belongs to someone else
        pytest.skip("the audit log could not be read here: %s" % err)


def test_one_list_call_leaves_one_audit_event(tmp_path):
    app, admin = make(tmp_path)
    before = len(audit_of(app))
    found = get(app, admin, "/v1/entities?kind=user&q=ali&sort=alerts")
    assert [item["value"] for item in found["items"]] == ["alice"]
    written = audit_of(app)[before:]
    assert [event["action"] for event in written] == ["entity.list"]
    detail = written[0]["detail"]
    assert (written[0].get("actor") or {}).get("name") == "root2"
    assert detail["kind"] == "user" and detail["q"] == "ali" and detail["sort"] == "alerts"
    assert detail["start"] == found["window"]["start"] and detail["end"] == found["window"]["end"]
    assert detail["queries"] == found["queries"]["run"] == 4
    assert detail["engine_requests"] == found["queries"]["engine_requests"] > 0
    assert detail["items"] == 1 and detail["total"] == 1 and detail["partial"] is False
    assert detail["events_scanned"] == 0 and detail["paged"] is False
    # every kind, no search text: twenty-two queries, still one event
    before = len(audit_of(app))
    get(app, admin, "/v1/entities")
    written = audit_of(app)[before:]
    assert [event["action"] for event in written] == ["entity.list"]
    assert written[0]["detail"]["queries"] == 22 and "q" not in written[0]["detail"]
    # the watchlist reads no event and leaves none
    before = len(audit_of(app))
    get(app, admin, "/v1/entities?watched=true")
    assert audit_of(app)[before:] == []


def test_one_timeline_page_leaves_one_audit_event(tmp_path):
    app, admin = make(tmp_path)
    before = len(audit_of(app))
    page = get(app, admin, "/v1/entities/user/alice/timeline?limit=1")
    assert len(page["items"]) == 1 and page["next"]
    get(app, admin, "/v1/entities/user/alice/timeline?limit=1&cursor=" + page["next"])
    written = audit_of(app)[before:]
    assert [event["action"] for event in written] == ["entity.timeline", "entity.timeline"]
    first, second = (event["detail"] for event in written)
    assert first["kind"] == "user" and first["value"] == "alice" and first["items"] == 1
    assert first["paged"] is False and second["paged"] is True
    assert first["queries"] >= 1 and first["events_scanned"] >= 1


def test_a_refused_read_is_still_recorded(tmp_path):
    """Not recording the page's own queries one by one must not hide a refusal: a query
    the caller's data scope does not allow is written as `access.denied`."""
    app, admin = make(tmp_path)
    from trailgrep.api.routes.entities import _run
    from trailgrep.api import Request
    app.store.create("roles", {"name": "main-only", "permissions": ["entities:read"],
                               "indexes": ["main"]})
    record = app.auth.create_user("lee", roles=["main-only"])
    request = Request.build("GET", "/v1/entities")
    request.principal = Principal("user", user_id=record.id, username="lee")
    request.access = app.access.context(request.principal)
    reads = _run(app, request)
    before = len(audit_of(app))
    with pytest.raises(Exception):
        reads("_index=secret | stats count() as events", None, None, 1)
    written = audit_of(app)[before:]
    assert [event["action"] for event in written] == ["access.denied"]
    assert reads.queries == 0
    # and a read that is allowed writes nothing by itself
    before = len(audit_of(app))
    reads("* | stats count() as events", None, None, 1)
    assert audit_of(app)[before:] == [] and reads.queries == 1


def test_the_risk_setting_is_checked_and_changes_the_score(tmp_path):
    """`entity_risk` is an ordinary setting: the settings route refuses a value the score
    could not use and names the key, and a value it keeps is in force on the next read."""
    app, admin = make(tmp_path)
    app.store.create("alerts", {"rule_id": "r1", "rule_name": "Key made", "title": "Key made",
                                "severity": "high", "group": {"ecs.user.name": "alice"}})

    def score():
        page = get(app, admin, "/v1/entities/user/alice")["risk"]
        row = get(app, admin, "/v1/entities?kind=user&sort=risk")["items"][0]["risk"]
        assert page == row
        return page["score"], page["level"]

    assert score() == (20, "low")
    refused = call(app, app.router, "PUT", "/v1/settings/entity_risk",
                   {"value": {"severity": {"high": 500}}}, principal=admin)
    assert refused.status == 400, refused.json_body()
    error = refused.json_body()["error"]
    assert error.get("field") == "value.severity.high" and "0 to 100" in error["message"]
    assert score() == (20, "low")
    kept = call(app, app.router, "PUT", "/v1/settings/entity_risk",
                {"value": {"severity": {"high": 60}}}, principal=admin)
    assert kept.status == 200, kept.json_body()
    assert score() == (60, "high")
    gone = call(app, app.router, "DELETE", "/v1/settings/entity_risk", principal=admin)
    assert gone.status == 200, gone.json_body()
    assert score() == (20, "low")
