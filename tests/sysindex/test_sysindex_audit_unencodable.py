"""An audit event that could not be shaped left the outbox and was in no index.

A change is made with a text that holds half of a surrogate pair, which a JSON string
may carry (`"\\ud83d"`: what a client sends when it cuts a text in the middle of an
emoji). The store writes the change and its audit event in one transaction. The
`sysindex` service could not encode the event, said one line in the log, and
acknowledged it with the rest of its batch: the event left the outbox and was in no
index. Nothing in the audit trail said that the record exists or who made it.

Now such a text is made encodable where the event is shaped (half a pair becomes
U+FFFD), so the event is indexed, and the outbox acknowledges only what was sent: an
event that cannot be shaped for another reason stays in the outbox.

A request body with half a pair is now refused with 400 where it is read, so no new
change is made with one; an audit event that the store holds with such a text (written
before bodies were checked) is indexed as said above.
"""

import json
import os
import sys

import pytest

pytest.importorskip("trailgrep.server")

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir,
                                "server"))

from server_testlib import PASSWORD, Client, Clock, make_app  # noqa: E402

from trailgrep.store import Store                              # noqa: E402
from trailgrep.sysindex import events as shapes                # noqa: E402
from trailgrep.sysindex.service import SysIndexService         # noqa: E402

from sysindex_testlib import FlakyEngine                       # noqa: E402

#: Half of a surrogate pair, as a JSON string carries it: six ASCII characters.
HALF = "\\ud83d"
SERVICES = ("trailgrep.sysindex.service",)
KEY = "test-secret-key-not-real-000007"


@pytest.fixture
def server(tmp_path):
    clock, logs = Clock(), []
    app = make_app(tmp_path, logs, clock, service_modules=SERVICES)
    admin = Client(app)
    assert admin.setup().status == 201
    yield app, admin, clock, logs
    app.close()


def _post(client, url, text):
    """A JSON body sent as its bytes, so that the escape reaches the server as written."""
    return client.send("POST", url, raw=text.encode("ascii"),
                       headers={"content-type": "application/json"})


def _waiting(app, action):
    return [event["event_id"] for event in app.store.drain_audit(5000)
            if event["action"] == action]


def _indexed(app, action):
    return [event["event_id"] for event in app.engine.events("audit")
            if event.get("action") == action]


def _role(description):
    return ('{"name": "night-shift", "description": "%s", "permissions": ["query:run", '
            '"users:manage"], "indexes": ["*"]}' % description)


#: (the action, the route, the body, what was made as the store holds it)
CHANGES = {
    "a new administrator": (
        "user.create", "/v1/users",
        '{"username": "eve@example.com", "password": "%s", "roles": ["admin"], '
        '"name": "Eve %s"}' % (PASSWORD, HALF),
        lambda app: [record.body.get("roles") for record in app.store.list_all("users")
                     if record.body.get("username") == "eve@example.com"]),
    "a new role": (
        "role.create", "/v1/roles", _role("on call " + HALF),
        lambda app: [record.body.get("permissions")
                     for record in app.store.list_all("roles")
                     if record.body.get("name") == "night-shift"]),
    "a new API key": (
        "api_key.create", "/v1/api-keys", '{"name": "ci %s"}' % HALF,
        lambda app: [record.id for record in app.store.list_all("api_keys")]),
}


@pytest.mark.parametrize("what", sorted(CHANGES))
def test_a_change_with_half_a_pair_is_refused_and_nothing_is_audited(server, what):
    app, admin, clock, logs = server
    action, url, body, made = CHANGES[what]
    before = _waiting(app, action)
    answer = _post(admin, url, body)
    assert answer.status == 400, answer.data()
    assert "surrogate" in answer.json_body()["error"]["message"]
    assert not made(app) and _waiting(app, action) == before


def test_the_audit_event_with_half_a_pair_that_the_store_holds_is_indexed(server):
    """As a version that did not check request bodies wrote it."""
    app, admin, clock, logs = server
    action = "role.create"
    written = [app.store.record_audit("usr_1", action, detail={"description": "on call \ud83d"})]
    assert [event_id for event_id in _waiting(app, action) if event_id in written] == written

    app.services["sysindex"].tick(clock.now + 5)
    assert [event_id for event_id in _indexed(app, action) if event_id in written] == written
    assert [event_id for event_id in _waiting(app, action) if event_id in written] == []
    listed = admin.get("/v1/audit?limit=500&action=" + action)
    assert listed.status == 200, listed.data()
    assert [item["id"] for item in listed.json_body()["items"] if item["id"] in written] == written
    assert not [line for line in logs if "could not be indexed" in line]
    stored = [event for event in app.engine.events("audit")
              if event.get("event_id") == written[0]]
    json.dumps(stored[0], ensure_ascii=False).encode("utf-8")       # it can be encoded
    assert "\ufffd" in json.dumps(stored[0], ensure_ascii=False)


def test_the_audit_event_of_a_plain_change_is_indexed_once(server):
    app, admin, clock, logs = server
    answer = _post(admin, "/v1/roles", _role("on call"))
    assert answer.status == 201, answer.data()
    written = _waiting(app, "role.create")
    assert len(written) == 1
    app.services["sysindex"].tick(clock.now + 5)
    assert _waiting(app, "role.create") == [] and _indexed(app, "role.create") == written


def test_the_text_is_what_json_carries():
    body = json.loads(_role("on call " + HALF))
    with pytest.raises(UnicodeEncodeError):
        body["description"].encode("utf-8")


# -- the service and the shapes themselves ----------------------------------------------

@pytest.fixture
def placed(tmp_path):
    clock, logs, engine = Clock(), [], FlakyEngine()
    store = Store(str(tmp_path / "trailgrep.db"), secret_key=KEY, clock=clock)
    service = SysIndexService(store, engine, now=clock, log=logs.append)
    service.start()
    yield store, service, engine, clock, logs
    store.close()


def _actions(engine):
    return sorted(event["action"] for event in engine.events("audit"))


def test_an_event_that_cannot_be_shaped_stays_in_the_outbox_and_the_rest_is_written(
        placed, monkeypatch):
    store, service, engine, clock, logs = placed
    real = shapes.audit_event

    def picky(raw, now):
        if raw.get("action") == "odd.one":
            raise ValueError("this event has no place in the index 4711")
        return real(raw, now)
    monkeypatch.setattr(shapes, "audit_event", picky)
    store.record_audit("usr_1", "role.create", detail={"n": 1})
    odd = store.record_audit("usr_1", "odd.one", detail={"n": 2})
    store.record_audit("usr_1", "role.update", detail={"n": 3})

    clock.advance(5)
    assert service.tick(clock.now)["drained"] == 2
    assert _actions(engine) == ["role.create", "role.update"]
    assert [event["event_id"] for event in store.drain_audit(10)] == [odd]
    assert any("4711" in line and "stays in the outbox" in line for line in logs), logs

    clock.advance(5)
    assert service.tick(clock.now)["drained"] == 0          # nothing is written twice
    assert _actions(engine) == ["role.create", "role.update"]
    assert store.audit_backlog() == 1

    monkeypatch.undo()                  # a program that can shape it writes it
    clock.advance(5)
    assert service.tick(clock.now)["drained"] == 1 and store.audit_backlog() == 0
    assert _actions(engine) == ["odd.one", "role.create", "role.update"]


def test_events_behind_ones_that_stay_are_still_written(placed, monkeypatch):
    store, service, engine, clock, logs = placed
    real = shapes.audit_event

    def picky(raw, now):
        if raw.get("action") == "odd.one":
            raise ValueError("this event has no place in the index")
        return real(raw, now)
    monkeypatch.setattr(shapes, "audit_event", picky)
    for n in range(3):
        store.record_audit("usr_1", "odd.one", detail={"n": n})
    clock.advance(5)
    assert service.tick(clock.now)["drained"] == 0 and store.audit_backlog() == 3
    for n in range(4):
        store.record_audit("usr_1", "role.update", detail={"n": n})
    clock.advance(5)
    assert service.tick(clock.now)["drained"] == 4 and store.audit_backlog() == 3
    assert _actions(engine) == ["role.update"] * 4


def test_half_a_pair_becomes_the_replacement_character_and_a_pair_its_character():
    now = 1798106700.0
    raw = {"event_id": "evt_1", "actor": "usr_1", "action": "role.create",
           "detail": {"note": "cut \ud83d", "whole": "\ud83d\ude00", "\udc00key": ["a\udfff"]}}
    event = shapes.finish(shapes.audit_event(raw, now), now)
    text = json.dumps(event, ensure_ascii=False)
    text.encode("utf-8")
    assert event["detail"]["note"] == "cut \ufffd"
    assert event["detail"]["whole"] == "\U0001f600"
    assert event["detail"]["\ufffdkey"] == ["a\ufffd"]
    assert shapes.encoded_size(event) > 0
    plain = {"event_id": "evt_2", "actor": "usr_1", "action": "role.create",
             "detail": {"note": "all of it \U0001f600"}}
    assert shapes.finish(shapes.audit_event(plain, now), now)["detail"] == plain["detail"]


def test_a_usage_event_named_with_half_a_pair_gets_an_id(placed):
    store, service, engine, clock, logs = placed
    first = service.write_usage({"metric": "queries_run", "amount": 1,
                                 "event_id": "run \ud83d"})
    again = service.write_usage({"metric": "queries_run", "amount": 1,
                                 "event_id": "run \ud83d"})
    assert first == again and service.flush() is True
    assert len(engine.events("usage")) == 1
