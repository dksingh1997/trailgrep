"""The audit log does not carry what an alert was made from.

An alert holds sample events and text the rule made from them, from whatever index they
were in. Its audit events used to name it by its title and to carry the whole record in
`before` and `after`. The audit log is read with its own permission, `audit:read`, so a
caller whose data scope hides an index read the titles of that index's alerts in
`GET /v1/audit` and on Home, and their sample events with a search of `_audit`.

Now the audit event of an alert names it by its rule and its id, and carries what people
did to it. The whole server answers here, through `App.handle`.
"""

import pytest
from scope_world import MARK, RULE_NAME, add_role, raise_alerts, sign_in, text_of, whole_app
from server_testlib import audit_events

from trailgrep.store.kinds import kind_spec

RANGE = {"start": "2026-12-01T00:00:00Z", "end": "2026-12-31T00:00:00Z", "limit": 200}
#: What an alert holds that is made from events, or is free text about them.
MADE_FROM_EVENTS = ("title", "group", "fields", "samples", "provenance", "runbook", "count",
                    "dedup_key", "notes", "window_start", "window_end", "event_time")


@pytest.fixture
def app(tmp_path, logs, clock):
    made = whole_app(tmp_path, logs, clock)
    yield made
    made.close()


@pytest.fixture
def world(app, admin, clock):
    """Three alerts: alice's event is in `main`; zed's and yan's are in `secret`, and
    their titles and sample events hold a value of those events. The auditor reads
    `main` only."""
    ids = raise_alerts(app, admin, clock, [
        ("main", "alice", "deploy-bot"), ("secret", "zed", "deploy-%s-1" % MARK),
        ("secret", "yan", "deploy-%s-2" % MARK)])
    add_role(admin, "main-auditor", ["alerts:read", "query:run", "indexes:read",
                                     "rules:read", "audit:read"], indexes=["main"])
    return ids, sign_in(app, admin, "lee@example.com", "main-auditor")


def of_alerts(items):
    return [item for item in items if item.get("target_kind") == "alerts"]


def test_the_alert_routes_hide_the_alerts_of_the_other_index(world, admin):
    """The control."""
    ids, lee = world
    listed = lee.get("/v1/alerts")
    assert listed.json_body()["total"] == 1 and MARK not in text_of(listed)
    for actor in ("zed", "yan"):
        assert lee.get("/v1/alerts/" + ids[actor]).status == 404
    assert lee.post("/v1/query", {"query": "_index=secret *"}).status == 403
    assert lee.post("/v1/query", {"query": "_index=_detections *"}).status == 403


def test_the_audit_log_names_an_alert_by_its_rule_and_never_by_its_title(world, admin):
    ids, lee = world
    for who in (lee, admin):
        log = who.get("/v1/audit?limit=200")
        assert log.status == 200 and MARK not in text_of(log)
        made = of_alerts(log.json_body()["items"])
        assert sorted(item["target_id"] for item in made) == sorted(ids.values())
        assert {item["target"] for item in made} == {RULE_NAME}
        assert all(item["summary"] == "system did alert.create on %s" % RULE_NAME
                   for item in made)


def test_home_shows_the_same_activity_without_the_titles(world, admin):
    ids, lee = world
    home = lee.get("/v1/home")
    assert home.status == 200 and MARK not in text_of(home)
    recent = home.json_body()["recent_activity"]["items"]
    assert {item["target"] for item in of_alerts(recent)} == {RULE_NAME}


def test_a_search_of_the_audit_index_finds_no_sample_event_and_no_title(world, app, admin):
    ids, lee = world
    assert app.services["sysindex"].drain_outbox() > 0
    found = lee.post("/v1/query", dict(RANGE, query="_index=_audit action=alert.create"))
    assert found.status == 200 and MARK not in text_of(found)
    events = found.json_body()["events"]
    assert len(events) == 3
    for event in events:
        assert set(event["after"]) <= set(kind_spec("alerts").audit_fields), \
            sorted(event["after"])
        assert event["after"]["rule_name"] == RULE_NAME and event["after"]["status"] == "open"
        assert event["target"]["name"] == RULE_NAME
    grouped = lee.post("/v1/query", dict(
        RANGE, query="_index=_audit action=alert.* | stats count() as n by "
                     "after.samples.requestParameters.userName, after.title"))
    assert MARK not in text_of(grouped)
    everything = lee.post("/v1/query", dict(RANGE, query="_index=_audit *"))
    assert everything.status == 200 and MARK not in text_of(everything)


def test_a_change_to_an_alert_is_recorded_with_what_was_done_and_nothing_else(world, app,
                                                                             admin):
    ids, lee = world
    before = len(audit_events(app))
    assert admin.patch("/v1/alerts/" + ids["zed"], {"action": "acknowledge"}).status == 200
    assert admin.patch("/v1/alerts/" + ids["zed"],
                       {"note": "the key is for deploy-%s-1" % MARK}).status == 200
    new = [event for event in audit_events(app)[before:] if event["action"] == "alert.update"]
    assert len(new) == 2
    first, second = new
    assert first["resource"] == {"kind": "alerts", "id": ids["zed"], "name": RULE_NAME}
    assert first["before"]["status"] == "open" and first["after"]["status"] == "acknowledged"
    assert first["after"]["acknowledged_by"] and "status" in first["changed"]
    # A note is free text about the events: the log says that it changed, not what to.
    assert "notes" in second["changed"] and "notes" not in second["after"]
    for event in new:
        assert MARK not in str(event)
        for side in ("before", "after"):
            assert not set(event[side]) & set(MADE_FROM_EVENTS), sorted(event[side])
    log = lee.get("/v1/audit?limit=200&action=alert.update")
    assert len(log.json_body()["items"]) == 2 and MARK not in text_of(log)


def test_an_event_pinned_to_a_case_is_not_copied_into_the_audit_log(world, app, admin):
    ids, lee = world
    made = admin.post("/v1/cases", {"title": "Keys for the deploy accounts"})
    assert made.status == 201, made.data()
    case_id = made.json_body()["id"]
    event = {"_time": "2026-12-20T10:10:51Z", "_id": "k1", "_index": "secret",
             "requestParameters": {"userName": "deploy-%s-1" % MARK}}
    before = len(audit_events(app))
    pinned = admin.post("/v1/cases/%s/pins" % case_id, {
        "kind": "event", "event": event, "origin": {"index": "secret"}})
    assert pinned.status in (200, 201), pinned.data()
    assert app.store.get("cases", case_id).body["pins"][0]["event"] == event
    new = [item for item in audit_events(app)[before:]
           if (item.get("resource") or {}).get("kind") == "cases"]
    assert new and all(MARK not in str(item) for item in new)
    assert any("pins" in (item.get("changed") or []) for item in new)
    assert all("pins" not in (item.get(side) or {}) for item in new
               for side in ("before", "after"))
    assert new[-1]["after"]["title"] == "Keys for the deploy accounts"
    assert app.services["sysindex"].drain_outbox() > 0
    found = lee.post("/v1/query", dict(RANGE, query="_index=_audit *"))
    assert found.status == 200 and MARK not in text_of(found)


def test_only_a_kind_made_from_events_is_cut_down():
    alerts = kind_spec("alerts")
    body = {"title": "T", "samples": [{"a": 1}], "status": "open", "rule_name": "R",
            "added_later": "x"}
    assert alerts.audit_body(body) == {"status": "open", "rule_name": "R"}
    assert alerts.label == "rule_name" and not set(MADE_FROM_EVENTS) & set(alerts.audit_fields)
    assert alerts.audit_body(None) is None
    for name in ("roles", "users", "rules", "sinks", "settings"):
        whole = {"name": "n", "anything": {"deep": [1, 2]}}
        assert kind_spec(name).audit_body(whole) is whole
    case = {"title": "T", "notes": [{"text": "n"}], "pins": [{"event": {"a": 1}}]}
    assert kind_spec("cases").audit_body(case) == {"title": "T", "notes": [{"text": "n"}]}


def test_the_audit_of_other_records_still_carries_them_whole(app, admin):
    before = len(audit_events(app))
    add_role(admin, "no-mail", ["query:run"], indexes=["main"], masked_fields=["user.email"])
    event = [event for event in audit_events(app)[before:]
             if event["action"] == "role.create"][0]
    assert event["resource"]["name"] == "no-mail"
    assert event["after"]["indexes"] == ["main"]
    assert event["after"]["masked_fields"] == ["user.email"]
