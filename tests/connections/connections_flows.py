"""Shared by the end-to-end flow tests (`test_connections_e2e_*.py`).

Each of those tests is one person connecting one source for the first time, using
nothing but the public API handlers: read the catalogue entry, make the usual mistakes,
test, create, see the first events, look at the health, pause, resume, edit, delete.
The only thing a test does besides calling handlers is move the clock and run the
service's tick, which is what the server's scheduler does.
"""

import json

from connections_conftest import AWS_ENVIRON
from trailgrep.connections import Clients, ConnectionsService


def guided(entry, method):
    """Assert that a catalogue entry tells a newcomer everything, and return the block
    of one way to connect: what the source is, what to prepare (in order), every field
    with an example and where to find it, the least privilege, and the time to the
    first event."""
    assert entry["about"] and entry["name"] and entry["title"] == entry["name"]
    assert entry["first_event"]["seconds"] > 0 and entry["first_event"]["text"]
    block = [item for item in entry["methods"] if item["method"] == method][0]
    assert block["available"] is True and block["unavailable_reason"] is None
    assert len(block["prepare"]) >= 2
    assert all(isinstance(step, str) and step.strip() for step in block["prepare"])
    assert block["permissions"] and all(block["permissions"])
    for field in block["fields"]:
        assert field["label"] and field["example"] and field["where"], field["name"]
    assert block["first_event"]["seconds"] > 0 and block["first_event"]["text"]
    assert block["flow"] and all(step.startswith(("POST ", "Send ")) for step in block["flow"])
    assert block["request"]["source_type"] == entry["id"]
    assert block["request"]["method"] == method
    return block


class Recorder(object):
    """Wraps the `api` fixture: every reply is kept, so a test can assert at its end
    that no secret was returned by any of them."""

    def __init__(self, api):
        self._api = api
        self.replies = []

    def __call__(self, method, url, json_body=None, **options):
        reply = self._api(method, url, json_body, **options)
        self.replies.append(reply.data().decode("utf-8", "replace"))
        return reply

    def never_returned(self, *secrets):
        for secret in secrets:
            assert secret and all(secret not in text for text in self.replies), secret


def error_of(reply, status=400):
    assert reply.status == status, reply.json_body()
    return reply.json_body()["error"]


def by_id(found):
    return {item["id"]: item for item in found["checks"]}


def failing(found):
    """The one check that failed: `(id, cause, detail, fix)`."""
    failed = [item for item in found["checks"] if item["status"] == "fail"]
    assert found["ok"] is False and len(failed) == 1, found
    assert failed[0]["detail"] and failed[0]["fix"]
    return failed[0]["id"], failed[0]["cause"], failed[0]["detail"], failed[0]["fix"]


def aws_service(app, clock, aws, transport, home):
    """The connections service with AWS behind `FakeAws` (conftest.py)."""
    clients = Clients(app.config, aws_transport=aws, collector_transport=transport,
                      clock=clock, sleep=lambda seconds: None,
                      environ=dict(AWS_ENVIRON, HOME=str(home)))
    service = ConnectionsService(app, clients=clients)
    app.services["connections"] = service
    return service


class FakeStream(object):
    """A reader of a `Stream`: hands out what is waiting on it and records commits."""

    def __init__(self, stream, config):
        self.stream = stream
        self.config = dict(config)
        self.committed = []
        self.closed = False

    def poll(self):
        assert not self.closed, "a closed reader was polled"
        return [self.stream.waiting.pop(0)] if self.stream.waiting else []

    def commit(self, positions):
        self.committed.append(dict(positions))

    def close(self):
        self.closed = True


class Stream(object):
    """What stands in for Kinesis or Kafka: records wait on it until a reader takes
    them, whichever reader that is. `readers` are the ones the service opened, newest
    last."""

    def __init__(self):
        self.waiting = []
        self.readers = []

    def put(self, batch):
        self.waiting.append(batch)


def stream_readers(svc):
    """Make the service read streams through `FakeStream`; returns the `Stream`."""
    stream = Stream()

    def factory(config, state):
        stream.readers.append(FakeStream(stream, config))
        return stream.readers[-1]
    svc.clients.stream_factory = factory
    return stream


def lifecycle(api, svc, clock, connection_id, name, arrive, count, calls=None,
              on_resume=None):
    """The second half of every flow, the same for each way to connect: pause, resume,
    edit, delete. `arrive()` makes the source deliver one more event; `count()` says
    how many events are indexed; `calls()`, when given, counts the requests made to the
    source, which must not grow while the connection is paused or once it is deleted;
    `on_resume()`, when given, is what the sender does once the connection is back."""
    path = "/v1/connections/%s" % connection_id
    before = count()
    calls = calls or (lambda: 0)
    made = calls()

    # Pause: nothing is collected, and the health says why.
    paused = api("POST", path + "/pause")
    assert paused.status == 200 and paused.json_body()["status"] == "paused"
    assert "resume" in paused.json_body()["reason"]
    arrive()
    svc.tick(clock.advance(70))
    assert count() == before and calls() == made
    assert api("GET", path + "/health").json_body()["status"] == "paused"

    # Resume: what arrived meanwhile is read, nothing twice.
    resumed = api("POST", path + "/resume")
    assert resumed.status == 200 and resumed.json_body()["state"] == "active"
    if on_resume is not None:
        on_resume()
    svc.tick(clock.advance(70))
    svc.tick(clock.advance(70))
    assert count() == before + 1
    assert api("GET", path + "/health").json_body()["status"] == "healthy"

    # Edit: the name and the expected cadence change; what cannot change says what to
    # do instead.
    edited = api("PUT", path, {"name": name + " (prod)", "expected_cadence": "15m"})
    assert edited.status == 200, edited.json_body()
    assert edited.json_body()["name"] == name + " (prod)"
    assert edited.json_body()["expected_cadence"] == "15m"
    fixed = error_of(api("PUT", path, {"index": "another-index"}))
    assert fixed["field"] == "index" and "Create a new connection" in fixed["message"]
    assert [item["name"] for item in api("GET", "/v1/connections").json_body()["items"]] == [
        name + " (prod)"]

    # Delete: the confirmation is asked for in words that can be followed blindly.
    asked = error_of(api("DELETE", path))
    assert asked["reason"] == "confirmation_required"
    assert asked["expected"] == {"name": name + " (prod)"}
    assert "DELETE %s with the JSON body %s" % (
        path, json.dumps(asked["expected"])) in asked["message"]
    mistyped = error_of(api("DELETE", path, {"name": name}))
    assert mistyped["reason"] == "confirmation_mismatch"
    assert mistyped["expected"] == asked["expected"]
    gone = api("DELETE", path, asked["expected"])
    assert gone.status == 200 and gone.json_body()["deleted"] is True
    assert "stay in the index" in gone.json_body()["note"]
    missing = error_of(api("GET", path), 404)
    assert "GET /v1/connections lists them" in missing["message"]
    listed = api("GET", "/v1/connections").json_body()
    assert listed == {"items": [], "next": None, "total": 0}
    arrive()
    made = calls()
    assert svc.tick(clock.advance(70))["ran"] == 0
    assert count() == before + 1 and calls() == made    # the events stay; nothing is read
