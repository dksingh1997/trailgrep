"""A request that is refused because of a legal hold is in the audit log.

Someone sends `DELETE /v1/indexes/main`, or a deletion of matching events, for an
index under legal hold. The server refuses with 409 `legal_hold`, which is right. It
used to write nothing: the audit log recorded a request refused for a missing
permission (403) and no other refusal, so nothing showed who had tried to remove held
data. Now the refusal is recorded like the other one: `access.denied`, outcome
`denied`, with the request, the index and the code `legal_hold`.

Everything goes through the real server app, with the stand-in engine.
"""

import json
import os
import sys

import pytest
from lifecycle_testlib import make_events

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(os.path.dirname(HERE), "server")
if PATH not in sys.path:
    sys.path.insert(0, PATH)

from server_testlib import PASSWORD, Client, Clock, make_app  # noqa: E402

from trailgrep.engine.fake import FakeEngine  # noqa: E402

HOLD = {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"}
ALICE = {"query": "user.name=alice", "reason": "tidy up", "confirm": 10}


@pytest.fixture
def app(tmp_path):
    engine = FakeEngine()
    engine.create_index("main", profile="lean")
    engine.add("main", make_events())
    made = make_app(tmp_path, [], Clock(1798113600.0), engine=engine,
                    route_modules=("core", "auth", "admin", "query", "indexes", "lifecycle"),
                    service_modules=("trailgrep.queryapi.service",
                                     "trailgrep.lifecycle.service"))
    yield made
    found = made.services.get("queryapi")
    if found is not None:
        found.stop()
    made.close()


@pytest.fixture
def admin(app):
    client = Client(app)
    assert client.setup().status == 201
    return client


def written(app):
    """The audit events written since the last call, oldest first."""
    events = app.store.drain_audit(10000)
    app.store.ack_audit([event["id"] for event in events])
    return events


def refusals(app):
    """The events of refused requests written since the last call."""
    return [event for event in written(app) if event.get("outcome") == "denied"]


def held(app, admin):
    answer = admin.post("/v1/indexes/main/legal-hold", HOLD)
    assert answer.status == 200, answer.json_body()
    assert [event["action"] for event in written(app)].count("index.hold") == 1


def refused_for_the_hold(answer):
    return answer.status == 409 and answer.json_body()["error"]["code"] == "legal_hold"


def says_it(event):
    """The event names the refusal, the hold as its reason and the index."""
    text = json.dumps(event)
    return event["action"] == "access.denied" and "legal_hold" in text and "main" in text


def test_a_refused_deletion_of_a_held_index_is_in_the_audit_log(app, admin):
    held(app, admin)
    assert refused_for_the_hold(admin.send("DELETE", "/v1/indexes/main"))
    assert "main" in app.engine.list_indexes()
    found = refusals(app)
    assert len(found) == 1, "no audit event says that the deletion was asked for"
    assert says_it(found[0]), found[0]
    assert "DELETE /v1/indexes" in json.dumps(found[0])


def test_a_refused_deletion_of_events_of_a_held_index_is_in_the_audit_log(app, admin):
    held(app, admin)
    assert refused_for_the_hold(admin.post("/v1/indexes/main/deletions", ALICE))
    found = refusals(app)
    assert len(found) == 1, "no audit event says that the deletion was asked for"
    assert says_it(found[0]), found[0]
    assert len(app.engine.events("main")) == 30


def test_a_refused_preview_of_a_deletion_under_hold_is_in_the_audit_log(app, admin):
    held(app, admin)
    assert refused_for_the_hold(admin.post("/v1/indexes/main/deletions",
                                           {"query": "user.name=alice", "dry_run": True}))
    found = refusals(app)
    assert len(found) == 1 and says_it(found[0]), found


def test_a_second_hold_that_is_refused_is_in_the_audit_log(app, admin):
    held(app, admin)
    assert refused_for_the_hold(admin.post("/v1/indexes/main/legal-hold", HOLD))
    found = refusals(app)
    assert len(found) == 1 and says_it(found[0]), found


def test_every_refused_request_is_one_event_and_names_who_sent_it(app, admin):
    held(app, admin)
    created = admin.post("/v1/users", {"username": "bea@example.com", "password": PASSWORD,
                                       "roles": ["admin"]})
    assert created.status == 201, created.json_body()
    bea = Client(app)
    assert bea.login("bea@example.com").status == 200
    written(app)
    assert refused_for_the_hold(bea.send("DELETE", "/v1/indexes/main"))
    assert refused_for_the_hold(admin.send("DELETE", "/v1/indexes/main"))
    found = refusals(app)
    assert len(found) == 2 and all(says_it(event) for event in found), found
    assert "bea@example.com" in json.dumps(found[0])
    assert "bea@example.com" not in json.dumps(found[1])


def test_a_request_refused_for_a_missing_permission_is_recorded_as_before(app, admin):
    held(app, admin)
    created = admin.post("/v1/users", {"username": "ann@example.com", "password": PASSWORD,
                                       "roles": ["analyst"]})
    assert created.status == 201, created.json_body()
    analyst = Client(app)
    assert analyst.login("ann@example.com").status == 200
    written(app)
    assert analyst.send("DELETE", "/v1/indexes/main").status == 403
    found = refusals(app)
    assert len(found) == 1 and found[0]["action"] == "access.denied"
    assert "legal_hold" not in json.dumps(found[0])
