"""The retention of a built-in index cannot be changed through the API.

`_audit`, `_usage` and `_detections` are the record of what happened here: nobody can
delete one of them, or events in them (409 `builtin_index`). A retention period does
what a deletion does, a little later: the engine holds it at once, and the next hourly
round of the server removes what is older. `PATCH /v1/indexes/_audit` took a period
all the same, from anyone who may change settings.

The real server app and the built-in engine in a folder. Nothing sleeps: the clock is
the server's and is moved by hand.
"""

import pytest
from lifecycle_testlib import NOW, Clock, data, error

from trailgrep import lifecycle
from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.sysindex import events as shapes

server = pytest.importorskip("trailgrep.server")

DAY = 86400
#: The built-in indexes as the start of the server makes them: engine name -> days.
PERIODS = {"audit": 2555, "usage": 1095, "detections": 1095}


def audit_event(event_id, when):
    return shapes.finish(shapes.audit_event({
        "event_id": event_id, "_time": when, "action": "rule.update",
        "actor": {"id": "usr_mallory", "type": "user", "name": "mallory"},
        "target": {"kind": "rule", "id": "aws.iam.new-key"}, "outcome": "success",
        "changed": ["status"]}, when), when)


@pytest.fixture
def real(tmp_path):
    clock = Clock()
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
    engine.create_index("main")
    for name, days in PERIODS.items():
        engine.create_index(name, retention_days=days)
    # Twenty changes of a rule, from 40 to 21 days ago, and one of this hour.
    old = [audit_event("aud_old_%03d" % number, NOW - (40 - number) * DAY)
           for number in range(20)]
    engine.ingest("audit", old + [audit_event("aud_this_hour", NOW - 600)])
    app = server.App({"data_dir": str(tmp_path / "data")}, engine=engine, clock=clock,
                     log=[].append, route_modules=("query", "indexes", "lifecycle"),
                     service_modules=("trailgrep.queryapi.service",
                                      "trailgrep.lifecycle.service"),
                     auth_overrides={"password_iterations": 1000},
                     env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})
    yield app, clock, engine
    found = app.services.get("queryapi")
    if found is not None:
        found.stop()
    app.close()


def operator(app):
    """Someone who may change settings and read the audit log: no right to delete
    events, none to place or release a hold, and not an admin."""
    app.store.create("roles", {"name": "ops", "indexes": ["*"], "permissions": [
        "settings:write", "indexes:read", "query:run", "audit:read"]})
    record = app.auth.create_user("mallory", roles=["ops"])
    return Principal("user", user_id=record.id, username="mallory")


def admin(app):
    record = app.auth.create_user("root", roles=["admin"])
    return Principal("user", user_id=record.id, username="root")


def patch(app, who, name, body):
    return call(app, app.router, "PATCH", "/v1/indexes/%s" % name, body, principal=who)


def old_changes(engine):
    found = engine.search(["audit"], {"size": 100, "query": {"match_all": {}}})
    return sorted(hit["_source"]["event_id"] for hit in found["hits"]["hits"]
                  if hit["_source"]["event_id"].startswith("aud_old_"))


def hourly_round(app, clock):
    """The server's own round an hour later: compare with the engine, then expire."""
    clock.advance(3600)
    return lifecycle.get(app).tick(clock.now)


def test_a_retention_period_for_the_audit_index_is_refused_and_the_trail_stays(real):
    app, clock, engine = real
    assert len(old_changes(engine)) == 20
    answer = patch(app, operator(app), "_audit", {"retention_days": 1, "confirm": "_audit"})
    hourly_round(app, clock)
    assert len(old_changes(engine)) == 20, (
        "a retention of one day for _audit was answered %d, and the next hourly round "
        "removed audit events" % answer.status)
    assert answer.status == 409 and error(answer)["code"] == "builtin_index"
    assert engine.retention("audit") == PERIODS["audit"]


@pytest.mark.parametrize("name, days", [("_audit", 5000), ("_audit", None),
                                        ("_usage", 30), ("_detections", 1)])
def test_no_change_of_the_retention_of_a_builtin_index_is_taken(real, name, days):
    """Longer, for ever and shorter alike, for each of the three, from an admin too."""
    app, clock, engine = real
    answer = patch(app, admin(app), name, {"retention_days": days, "confirm": name})
    assert answer.status == 409 and error(answer)["code"] == "builtin_index", data(answer)
    assert engine.retention(name[1:]) == PERIODS[name[1:]]


def test_the_engine_name_of_a_builtin_index_is_no_way_around(real):
    app, clock, engine = real
    answer = patch(app, admin(app), "audit", {"retention_days": 1, "confirm": "audit"})
    assert answer.status in (404, 409), data(answer)
    hourly_round(app, clock)
    assert engine.retention("audit") == PERIODS["audit"]
    assert len(old_changes(engine)) == 20


def test_the_description_of_a_builtin_index_can_still_be_changed(real):
    app, clock, engine = real
    answer = patch(app, admin(app), "_audit", {"description": "Who did what here"})
    assert answer.status == 200, data(answer)
    assert app.store.find("indexes", "audit").body["description"] == "Who did what here"
    assert engine.retention("audit") == PERIODS["audit"]


def test_the_retention_of_an_index_of_ones_own_is_changed_as_before(real):
    app, clock, engine = real
    answer = patch(app, operator(app), "main", {"retention_days": 30, "confirm": "main"})
    assert answer.status == 200, data(answer)
    assert engine.retention("main") == 30
