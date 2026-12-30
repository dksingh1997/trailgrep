"""A buffer object that is gone from the store before its events were indexed.

Pulled, pushed and streamed events are written to a buffer object first and indexed
from it. A buffer object that is remembered as pending and is not in the store (a disk
that is not mounted lists as empty; a lifecycle rule; a person) was taken for one that
needs no more work: a pull moved its cursor past events that nobody indexed, and a
pushed file left the list without a word. Now it is a failed run that the health page
shows, a pull asks the vendor for the same events again, and a pushed or streamed file
is looked for three times before it is given up as a file that failed.
"""

import json

import pytest

from trailgrep.connections import runner as running

INDEX = "okta-system"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "00secret-token-value"}}
PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}


def okta_event(number, minute):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:%02d:00.000Z" % minute,
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice@example.com", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


def health_of(api, connection_id):
    return api("GET", "/v1/connections/%s/health" % connection_id).json_body()


def waiting_poll(api, svc, transport, clock, engine):
    """A pull connection whose first poll is buffered and not indexed: the engine was
    down. Returns `(connection id, key of the buffer object)`."""
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    transport.add(200, [okta_event(1, 50), okta_event(2, 55)])
    engine.down = True
    svc.tick(clock.advance(10))
    engine.down = False
    state = svc.state.get(made["id"])
    key, = state["pending"]["keys"]
    assert "cursor" not in state
    return made["id"], key


def test_a_poll_whose_buffer_is_gone_does_not_move_the_cursor(
        app, api, svc, transport, clock, engine):
    connection_id, key = waiting_poll(api, svc, transport, clock, engine)
    svc.clients.system_store().delete(key)
    svc.tick(clock.advance(1000))
    state = svc.state.get(connection_id)
    # Nothing was indexed, so the cursor is where it was and the vendor was not asked
    # for what comes after these events.
    assert app.engine.events(INDEX) == []
    assert "cursor" not in state and len(transport.requests) == 1
    error = health_of(api, connection_id)["errors"]["last_error"]
    assert error["kind"] == "other" and key in error["message"]
    assert "asked for again" in error["message"]


def test_the_events_of_that_poll_are_asked_for_again_and_indexed(
        app, api, svc, transport, clock, engine):
    connection_id, key = waiting_poll(api, svc, transport, clock, engine)
    svc.clients.system_store().delete(key)
    svc.tick(clock.advance(1000))
    state = svc.state.get(connection_id)
    assert "pending" not in state and "cursor" not in state
    # The next run polls from the cursor that was saved, which is the same as before.
    transport.add(200, [okta_event(1, 50), okta_event(2, 55)])
    svc.tick(clock.advance(1000))
    assert len(transport.requests) == 2
    assert sorted(event["uuid"] for event in app.engine.events(INDEX)) == ["uuid-1", "uuid-2"]
    state = svc.state.get(connection_id)
    assert "pending" not in state and state["cursor"]["value"] is not None
    assert health_of(api, connection_id)["status"] == "healthy"


def test_a_buffer_that_is_there_moves_the_cursor_as_before(
        app, api, svc, transport, clock, engine):
    connection_id, key = waiting_poll(api, svc, transport, clock, engine)
    transport.add(200, [])
    svc.tick(clock.advance(1000))
    assert sorted(event["uuid"] for event in app.engine.events(INDEX)) == ["uuid-1", "uuid-2"]
    state = svc.state.get(connection_id)
    assert "pending" not in state and state["cursor"]["value"] is not None


@pytest.fixture
def pushed(api, svc):
    """A push connection with two requests stored and not indexed:
    `(connection id, keys of the two buffer objects)`."""
    made = api("POST", "/v1/connections", PUSH).json_body()
    path = "/v1/collect/http/%s" % made["receiver"]["id"]
    headers = {"Authorization": "Bearer %s" % made["receiver"]["token"]}
    for number in range(2):
        body = json.dumps({"timestamp": "2026-12-20T11:59:0%dZ" % number, "user": "alice",
                           "message": "hello %d" % number}).encode("utf-8")
        assert api("POST", path, body=body, headers=headers).status == 200
    keys = svc.state.pending(made["id"])
    assert len(keys) == 2
    return made["id"], keys


def test_a_pushed_file_that_is_gone_is_a_failed_run_and_stays_on_the_list(
        app, api, svc, clock, pushed):
    connection_id, keys = pushed
    svc.clients.system_store().delete(keys[0])
    svc.tick(clock.advance(10))
    # The file that is there is indexed. The one that is gone is not forgotten.
    assert [event["message"] for event in app.engine.events("custom-json")] in (
        ["hello 1"], ["hello 0"])
    assert svc.state.pending(connection_id) == [keys[0]]
    found = health_of(api, connection_id)
    assert found["pending_objects"] == 1
    assert found["errors"]["last_error"]["kind"] == "other"
    assert keys[0] in found["errors"]["last_error"]["message"]
    assert "failed_objects" not in svc.state.get(connection_id)


def test_a_pushed_file_that_comes_back_is_indexed(app, api, svc, clock, pushed):
    connection_id, keys = pushed
    store = svc.clients.system_store()
    with store.open(keys[0]) as stream:
        data = stream.read()
    store.delete(keys[0])
    svc.tick(clock.advance(10))
    store.put(keys[0], data)            # the disk is mounted again
    svc.tick(clock.advance(1000))
    assert sorted(event["message"] for event in app.engine.events("custom-json")) == [
        "hello 0", "hello 1"]
    assert svc.state.pending(connection_id) == []
    state = svc.state.get(connection_id)
    assert "gone_buffers" not in state and "failed_objects" not in state
    assert health_of(api, connection_id)["status"] == "healthy"


def test_a_pushed_file_that_stays_gone_is_given_up_as_a_failed_file(
        app, api, svc, clock, pushed):
    connection_id, keys = pushed
    svc.clients.system_store().delete(keys[0])
    for attempt in range(running.GONE_ATTEMPTS):
        assert keys[0] in svc.state.pending(connection_id), attempt
        svc.tick(clock.advance(1000))
        assert health_of(api, connection_id)["errors"]["last_error"] is not None
    # After the last look it leaves the list, counted as a file that failed.
    assert svc.state.pending(connection_id) == []
    state = svc.state.get(connection_id)
    assert state["failed_objects"] == 1 and "gone_buffers" not in state
    message = health_of(api, connection_id)["errors"]["last_error"]["message"]
    assert "given up" in message and keys[0] in message
    svc.tick(clock.advance(1000))
    assert svc.state.get(connection_id)["failed_objects"] == 1
