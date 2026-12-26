"""Retention that reaches the engine: PATCH applies it, a shorter period needs the name
of the index, and the reconcile pushes the store to the engine where they differ."""

from lifecycle_testlib import data, error, stamp, store_audit

from trailgrep.engine import EngineError
from trailgrep.lifecycle import retention

DAY = 86400


def patch(api, name, days, confirm=True, **options):
    body = {"retention_days": days}
    if confirm:
        body["confirm"] = name
    return api("PATCH", "/v1/indexes/%s" % name, body, **options)


def test_a_new_period_is_in_the_engine_when_the_request_answers(api, app, clock):
    found = data(patch(api, "main", 90))
    assert found["applied"] is True and "notes" not in found
    assert app.engine.retention("main") == 90
    assert found["retention_days"] == 90 and found["retention_engine_days"] == 90
    assert found["retention_applied"] is True
    assert found["retention_applied_at"] == stamp(clock.now)
    listed = [item for item in data(api("GET", "/v1/indexes"))["items"]
              if item["name"] == "main"][0]
    assert listed["retention_engine_days"] == 90 and listed["retention_applied"] is True
    # null keeps events for ever: the engine's period is removed.
    forever = data(patch(api, "main", None, confirm=False))
    assert forever["applied"] is True and forever["retention_days"] is None
    assert app.engine.retention("main") is None


def test_an_index_created_with_a_period_has_it_in_the_engine(api, app):
    response = api("POST", "/v1/indexes", {"name": "cold", "retention_days": 30})
    assert response.status == 201, data(response)
    assert app.engine.retention("cold") == 30
    assert data(response)["retention_engine_days"] == 30


def test_a_shorter_period_deletes_events_so_it_needs_the_name(api, app):
    patch(api, "main", 90)
    refused = patch(api, "main", 30, confirm=False)
    assert refused.status == 400 and error(refused)["code"] == "confirm_required"
    assert error(refused)["field"] == "confirm"
    assert app.engine.retention("main") == 90
    wrong = api("PATCH", "/v1/indexes/main", {"retention_days": 30, "confirm": "other"})
    assert wrong.status == 400 and app.engine.retention("main") == 90
    assert patch(api, "main", 30).status == 200 and app.engine.retention("main") == 30
    # Longer needs none; from "for ever" to any period is shorter.
    assert patch(api, "main", 60, confirm=False).status == 200
    patch(api, "main", None, confirm=False)
    assert patch(api, "main", 3650, confirm=False).status == 400


def test_the_change_is_audited_with_the_old_and_the_new_period(api, app):
    # The record of a change is the one the store writes with it: `changed`, `before`
    # and `after`, as for users and roles. One for each request.
    store_audit(app)
    patch(api, "main", 90)
    first = store_audit(app)
    # The server had stored nothing about this index: its record is made, once.
    assert [item["action"] for item in first] == ["index.create", "index.update"]
    assert first[0]["after"] == {"name": "main"}
    assert first[1]["before"] == {"name": "main"} and first[1]["after"]["retention_days"] == 90
    assert first[1]["detail"] == {"retention_in_force": None, "legal_hold": False,
                                  "applied": True}
    patch(api, "main", 30)
    second = store_audit(app)
    assert [item["action"] for item in second] == ["index.update"]
    record = second[0]
    assert record["resource"] == {"kind": "indexes", "id": "main", "name": "main"}
    assert (record["before"]["retention_days"], record["after"]["retention_days"]) == (90, 30)
    assert "retention_days" in record["changed"]
    assert record["detail"] == {"retention_in_force": 90, "legal_hold": False, "applied": True}
    assert record["actor"]["type"] == "system"         # the caller of the test app
    # A description is one record too, and nothing is recorded a second time by hand.
    api("PATCH", "/v1/indexes/main", {"description": "Sign-ins"})
    third = store_audit(app)
    assert [(item["action"], item["changed"]) for item in third] == [
        ("index.update", ["description"])]
    assert [item for item in app.audit_log if item["action"].startswith("index.")] == []


def test_changing_retention_needs_the_permission_that_changes_indexes(api, app, user):
    analyst = user("ann", "analyst")
    assert patch(api, "main", 90, principal=analyst).status == 403
    assert app.engine.retention("main") is None


def test_an_engine_that_refuses_keeps_the_period_for_the_next_tick(api, app, life, clock,
                                                                  monkeypatch):
    real = app.engine.set_retention

    def refuse(name, days):
        raise EngineError("the metastore is not reachable", status=503)
    monkeypatch.setattr(app.engine, "set_retention", refuse)
    found = data(patch(api, "main", 90))
    assert found["applied"] is False and found["retention_days"] == 90
    assert "tried again" in found["notes"][0]
    assert found["retention_applied"] is False and found["retention_applied_at"] is None
    assert app.store.get("indexes", "main").body["retention_pending"] is True
    # Still down: the tick reports the index as failed and keeps it pending.
    assert life.tick()["retention"]["failed"] == ["main"]
    monkeypatch.setattr(app.engine, "set_retention", real)
    clock.advance(60)
    assert life.tick()["retention"] == {"checked": ["main"], "changed": ["main"], "failed": []}
    assert app.engine.retention("main") == 90
    body = app.store.get("indexes", "main").body
    assert body["retention_pending"] is False
    assert body["retention_applied_at"] == stamp(clock.now)
    # Nothing left to do on the next ticks.
    clock.advance(60)
    assert life.tick()["retention"] == {"checked": [], "changed": [], "failed": []}


def test_the_daily_reconcile_puts_back_a_period_changed_behind_our_back(api, app, life, clock):
    patch(api, "main", 90)
    assert life.tick()["retention"]["changed"] == []          # the first tick reads all
    app.engine.set_retention("main", 7)                       # someone used the engine's API
    clock.advance(3600)
    assert life.tick()["retention"]["checked"] == []          # not a day yet
    assert app.engine.retention("main") == 7
    clock.advance(DAY)
    assert life.tick()["retention"] == {"checked": ["main"], "changed": ["main"], "failed": []}
    assert app.engine.retention("main") == 90


def test_reconcile_can_be_called_by_itself(api, app, clock):
    patch(api, "main", 90)
    app.engine.set_retention("main", None)
    assert retention.reconcile(app, clock.now) == {"checked": ["main"], "changed": ["main"],
                                                   "failed": []}
    assert app.engine.retention("main") == 90
    assert retention.reconcile(app, clock.now)["changed"] == []


def test_an_index_nobody_set_a_period_for_is_left_as_the_engine_has_it(api, app, life):
    # A connection created `other` with its own period; nothing here ever set one.
    app.engine.set_retention("other", 45)
    assert life.tick()["retention"] == {"checked": [], "changed": [], "failed": []}
    assert app.engine.retention("other") == 45
    shown = data(api("GET", "/v1/indexes/other"))
    assert shown["retention_days"] is None and shown["retention_engine_days"] == 45
    assert shown["retention_applied"] is None


def test_a_record_of_an_index_the_engine_no_longer_has_is_skipped(api, app, life):
    patch(api, "main", 90)
    app.engine.delete_index("main")
    assert life.tick()["retention"] == {"checked": [], "changed": [], "failed": []}


def test_an_engine_that_cannot_change_retention_is_said_so(app):
    class Old(object):
        def list_indexes(self):
            return ["main"]
    app.store.create("indexes", {"name": "main", "retention_days": 30,
                                 "retention_managed": True})
    app._engine = Old()
    found = retention.apply(app, "main")
    assert found == {"applied": False, "managed": True, "engine_days": None,
                     "note": retention.CANNOT}
    assert app.store.get("indexes", "main").body["retention_pending"] is True
    assert retention.reconcile(app)["failed"] == ["main"]


def test_one_part_of_the_tick_failing_does_not_stop_the_others(app, life, monkeypatch):
    def broken(now):
        raise RuntimeError("no figures")
    monkeypatch.setattr(life.budget, "tick", broken)
    found = life.tick()
    assert found["budget"] is None and found["retention"] is not None
    assert found["deletions"] == {"applied": 0, "requeued": 0, "pending": 0}
    assert any("budget could not be checked" in line for line in app.logs)
