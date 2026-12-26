"""Legal hold: the engine keeps everything, nothing can be deleted, and who placed and
released it is in the audit log."""

import pytest
from lifecycle_testlib import NOW, data, error, stamp, store_audit

from trailgrep.engine import INDEX_PREFIX

HOLD = "/v1/indexes/main/legal-hold"
AUDIT = INDEX_PREFIX + "audit"      # the engine index behind `_audit`
REASON = {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"}
OFF = {"on": False, "reason": None, "reference": None, "by": None, "at": None, "until": None}


def retain(api, name, days):
    response = api("PATCH", "/v1/indexes/%s" % name, {"retention_days": days, "confirm": name})
    assert response.status == 200, data(response)
    return data(response)


def test_a_hold_stops_the_engine_removing_events_and_the_release_puts_the_period_back(
        api, app, clock, user):
    retain(api, "main", 30)
    tester = user("tester", "admin")
    response = api("POST", HOLD, dict(REASON, until="2027-06-30T00:00:00Z"), principal=tester)
    assert response.status == 200, data(response)
    found = data(response)
    assert found == {"name": "main",
                     "legal_hold": {"on": True, "reason": "Litigation notice 2026-17",
                                    "reference": "MATTER-17", "by": "tester",
                                    "at": stamp(NOW), "until": "2027-06-30T00:00:00Z"},
                     "retention": {"days": 30, "engine_days": None, "applied": True}}
    assert app.engine.retention("main") is None
    shown = data(api("GET", "/v1/indexes/main"))
    assert shown["legal_hold"] == found["legal_hold"]
    assert shown["retention_days"] == 30 and shown["retention_engine_days"] is None
    assert shown["retention_applied"] is False
    listed = [item for item in data(api("GET", "/v1/indexes"))["items"]
              if item["name"] == "main"][0]
    assert listed["legal_hold"]["on"] is True and listed["legal_hold"]["by"] == "tester"

    clock.advance(3600)
    released = api("DELETE", HOLD, {"reason": "Matter closed"}, principal=tester)
    assert released.status == 200, data(released)
    assert data(released) == {"name": "main", "legal_hold": OFF,
                              "retention": {"days": 30, "engine_days": 30, "applied": True}}
    assert app.engine.retention("main") == 30
    after = data(api("GET", "/v1/indexes/main"))
    assert after["legal_hold"] == OFF and after["retention_applied"] is True
    last = app.store.get("indexes", "main").body["last_hold"]
    assert last["released_by"] == "tester" and last["release_reason"] == "Matter closed"
    assert last["released_at"] == stamp(NOW + 3600) and last["at"] == stamp(NOW)


def test_both_are_audited_with_who_when_and_why(api, app, clock, user):
    tester = user("tester", "admin")
    retain(api, "main", 90)
    store_audit(app)
    api("POST", HOLD, REASON, principal=tester)
    clock.advance(60)
    api("DELETE", HOLD + "?reason=Matter%20closed", principal=tester)
    placed, released = [item for item in app.audit_log if item["action"].startswith("index.hold")]
    assert placed["action"] == "index.hold" and placed["target"] == "main"
    assert placed["actor"]["name"] == "tester"
    assert placed["detail"]["reason"] == "Litigation notice 2026-17"
    assert placed["detail"]["reference"] == "MATTER-17"
    assert placed["detail"]["engine_keeps_everything"] is True
    assert released["action"] == "index.hold_release"
    assert released["detail"]["reason"] == "Matter closed"
    assert released["detail"]["held_since"] == stamp(NOW)
    assert released["detail"]["held_by"] == "tester"
    assert released["detail"]["hold_reason"] == "Litigation notice 2026-17"
    # One record each: the handler's own record replaces the automatic one.
    assert len([item for item in app.audit_log if item["action"].startswith("index.hold")]) == 2
    # The store writes `index.update` for every change of an index record and cannot be
    # told another action, so each hold request leaves one beside its own record. The
    # record is written once for a request, and its event says what it belongs to.
    stored = store_audit(app)
    assert [item["action"] for item in stored] == ["index.update", "index.update"]
    assert stored[0]["detail"] == {"legal_hold": "placed", "reason": "Litigation notice 2026-17",
                                   "reference": "MATTER-17", "engine_keeps_everything": True}
    assert "legal_hold" in stored[0]["changed"] and stored[0]["after"]["legal_hold"] is True
    assert stored[1]["detail"] == {"legal_hold": "released", "reason": "Matter closed",
                                   "reference": "MATTER-17", "retention_applied": True}
    assert stored[1]["after"]["legal_hold"] is False


def test_a_held_index_cannot_be_deleted(api, app):
    api("POST", HOLD, REASON)
    refused = api("DELETE", "/v1/indexes/main?confirm=main")
    assert refused.status == 409, data(refused)
    assert error(refused)["code"] == "legal_hold"
    assert error(refused)["legal_hold"]["reason"] == "Litigation notice 2026-17"
    assert "main" in app.engine.list_indexes() and len(app.engine.events("main")) == 30
    api("DELETE", HOLD, {"reason": "Matter closed"})
    assert api("DELETE", "/v1/indexes/main?confirm=main").status in (200, 204)
    assert "main" not in app.engine.list_indexes()


def test_events_of_a_held_index_cannot_be_deleted(api, app):
    api("POST", HOLD, REASON)
    for body in ({"query": "user.name=alice", "dry_run": True},
                 {"query": "user.name=alice", "reason": "Erasure", "confirm": 10}):
        refused = api("POST", "/v1/indexes/main/deletions", body)
        assert refused.status == 409 and error(refused)["code"] == "legal_hold"
    assert app.engine.delete_tasks("main") == []
    api("DELETE", HOLD, {"reason": "Matter closed"})
    preview = api("POST", "/v1/indexes/main/deletions",
                  {"query": "user.name=alice", "dry_run": True})
    assert preview.status == 200 and data(preview)["count"] == 10


def test_a_retention_change_under_hold_is_saved_and_waits_for_the_release(api, app):
    retain(api, "main", 90)
    api("POST", HOLD, REASON)
    found = retain(api, "main", 7)
    assert found["retention_days"] == 7 and found["applied"] is False
    assert "legal hold" in found["notes"][0]
    assert app.engine.retention("main") is None
    assert found["retention_engine_days"] is None and found["legal_hold"]["on"] is True
    assert found["retention_applied"] is False        # the period is not in force
    record = store_audit(app, "index.update")[-1]
    assert (record["before"]["retention_days"], record["after"]["retention_days"]) == (90, 7)
    assert record["detail"] == {"retention_in_force": 90, "legal_hold": True, "applied": False}
    released = data(api("DELETE", HOLD, {"reason": "Matter closed"}))
    assert released["retention"] == {"days": 7, "engine_days": 7, "applied": True}
    assert app.engine.retention("main") == 7


def test_a_hold_survives_the_reconcile(api, app, life, clock):
    retain(api, "main", 30)
    api("POST", HOLD, REASON)
    app.engine.set_retention("main", 30)        # someone put the period back in the engine
    clock.advance(2 * 86400)
    assert life.tick()["retention"]["changed"] == ["main"]
    assert app.engine.retention("main") is None


def test_a_hold_on_an_index_with_the_engines_own_period_restores_it(api, app):
    # Nothing here ever set a period for `other`; a connection gave the engine 45 days.
    app.engine.set_retention("other", 45)
    placed = data(api("POST", "/v1/indexes/other/legal-hold", REASON))
    assert placed["retention"] == {"days": 45, "engine_days": None, "applied": True}
    assert app.engine.retention("other") is None
    api("DELETE", "/v1/indexes/other/legal-hold", {"reason": "Matter closed"})
    assert app.engine.retention("other") == 45


def test_the_audit_index_can_be_held(api, app):
    app.engine.add(AUDIT, [{"_time": stamp(NOW - 5), "action": "user.login"}])
    app.engine.set_retention(AUDIT, 365)
    placed = api("POST", "/v1/indexes/_audit/legal-hold", REASON)
    assert placed.status == 200, data(placed)
    assert data(placed)["name"] == "_audit" and data(placed)["legal_hold"]["on"] is True
    assert app.engine.retention(AUDIT) is None
    shown = [item for item in data(api("GET", "/v1/indexes"))["items"]
             if item["name"] == "_audit"][0]
    assert shown["legal_hold"]["on"] is True and shown["builtin"] is True
    api("DELETE", "/v1/indexes/_audit/legal-hold", {"reason": "Matter closed"})
    assert app.engine.retention(AUDIT) == 365


def test_a_second_hold_and_a_release_without_one_are_refused(api):
    assert api("POST", HOLD, REASON).status == 200
    again = api("POST", HOLD, {"reason": "Another matter"})
    assert again.status == 409 and error(again)["code"] == "legal_hold"
    assert api("DELETE", HOLD, {"reason": "Matter closed"}).status == 200
    none = api("DELETE", HOLD, {"reason": "Matter closed"})
    assert none.status == 409 and error(none)["code"] == "no_legal_hold"


@pytest.mark.parametrize("body, field", [
    ({}, "reason"),
    ({"reason": ""}, "reason"),
    ({"reason": "   "}, "reason"),
    ({"reason": 5}, "reason"),
    ({"reason": "x" * 501}, "reason"),
    ({"reason": "Matter", "reference": ["a"]}, "reference"),
    ({"reason": "Matter", "until": "2020-01-01T00:00:00Z"}, "until"),
    ({"reason": "Matter", "until": "soon"}, "until"),
    ({"reason": "Matter", "by": "someone else"}, "by"),
    ({"reason": "Matter", "on": True}, "on"),
])
def test_a_hold_request_that_is_refused_changes_nothing(api, app, body, field):
    refused = api("POST", HOLD, body)
    assert refused.status == 400, data(refused)
    assert error(refused)["field"] == field
    assert data(api("GET", "/v1/indexes/main"))["legal_hold"] == OFF
    assert [item for item in app.audit_log if item["action"] == "index.hold"] == []


def test_a_release_needs_a_reason_and_takes_nothing_else(api):
    api("POST", HOLD, REASON)
    assert error(api("DELETE", HOLD))["field"] == "reason"
    assert error(api("DELETE", HOLD, {"reason": "Closed", "force": True}))["field"] == "force"
    assert data(api("GET", "/v1/indexes/main"))["legal_hold"]["on"] is True


def test_only_an_administrator_can_hold_and_release(api, app, user):
    for role in ("analyst", "viewer", "detection_engineer"):
        if app.store.find("roles", role) is None and role != "analyst":
            continue
        person = user("p-%s" % role.replace("_", "-"), role)
        assert api("POST", HOLD, REASON, principal=person).status == 403
    assert data(api("GET", "/v1/indexes/main"))["legal_hold"] == OFF
    admin = user("root", "admin")
    assert api("POST", HOLD, REASON, principal=admin).status == 200
    analyst = user("ann", "analyst")
    assert api("DELETE", HOLD, {"reason": "Closed"}, principal=analyst).status == 403
    assert data(api("GET", "/v1/indexes/main"))["legal_hold"]["by"] == "root"
    # Everyone who can see the index sees the hold.
    assert data(api("GET", "/v1/indexes/main", principal=analyst))["legal_hold"]["on"] is True


def test_an_unknown_index_cannot_be_held(api):
    assert api("POST", "/v1/indexes/nope/legal-hold", REASON).status == 404
    assert api("DELETE", "/v1/indexes/nope/legal-hold", {"reason": "x"}).status == 404
