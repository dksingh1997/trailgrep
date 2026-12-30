"""A buffer file that is in Trailgrep's store and cannot be read for a while.

The events of a poll, of a push request and of a stream are written to buffer files and
indexed from them. A disk that answers an I/O error, or a bucket that answers 503 to a
read, takes the write and the listing and fails the read. Each run that could not read
the file used up one of the file's three attempts and ended as a run that went well, so
after three runs, ten seconds apart, the file was given up: the cursor of the vendor
moved past events that were never indexed, a pushed or streamed file left the list of
what waits, and the connection said nothing was wrong.

Now a read that failed because of the store is none of the attempts. The file stays one
that is still to be read, the run fails and says which file could not be read, the
connection waits longer between two tries, and when the store answers again the file is
indexed.
"""

import errno
import json
import os

import pytest

from connections_flows import stream_readers
from trailgrep.connections import ConnectionsService
from trailgrep.objstore import LocalStore
from trailgrep.streams.state import StreamBatch

INDEX = "okta-system"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}
PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}
STREAM = {"source_type": "custom:json", "method": "stream", "name": "App stream",
          "config": {"kind": "kinesis", "stream": "app-logs", "region": "us-east-1",
                     "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                     "secret_access_key": "stream-secret-key-EXAMPLE"}}


class _Breaking(object):
    """The bytes of a file that stop coming after `good` of them."""

    def __init__(self, inner, good):
        self.inner, self.left = inner, good

    def read(self, size=-1):
        if self.left <= 0:
            raise OSError(errno.EIO, "Input/output error")
        data = self.inner.read(min(size, self.left) if size and size > 0 else self.left)
        self.left -= len(data)
        return data

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.inner.close()


class AwayStore(LocalStore):
    """Trailgrep's own object store on a disk that takes writes and listings and
    answers reads with an error for a while. `breaks`: the reads do not fail when the
    file is opened but after this share of its bytes."""

    def __init__(self, root):
        LocalStore.__init__(self, root)
        self.away = False
        self.refused = 0
        self.breaks = None

    def open(self, key, *args, **kwargs):
        if self.away:
            self.refused += 1
            if self.breaks is None:
                raise OSError(errno.EIO, "Input/output error", key)
            size = os.path.getsize(os.path.join(self.root, key))
            return _Breaking(LocalStore.open(self, key, *args, **kwargs),
                             int(size * self.breaks))
        return LocalStore.open(self, key, *args, **kwargs)


@pytest.fixture
def store(app, svc):
    made = AwayStore(os.path.join(app.config["data_dir"], "objects"))
    svc.clients._system_store = made
    return made


def okta_event(number, minute=50):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:%02d:00.000Z" % minute,
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice@example.com", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


def stored(app):
    return sorted(event["uuid"] for event in app.engine.events(INDEX))


def health_of(api, connection_id):
    return api("GET", "/v1/connections/%s/health" % connection_id).json_body()


def test_the_cursor_does_not_pass_events_whose_buffer_could_not_be_read(
        app, api, svc, transport, clock, store):
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    events = [okta_event(number, 50 + number) for number in range(5)]
    wanted = sorted(event["uuid"] for event in events)

    transport.add(200, events)
    store.away = True                     # written, and cannot be read back for a while
    svc.tick(clock.advance(10))
    first = svc.state.get(made["id"])
    assert first["pending"]["keys"] and "cursor" not in first and stored(app) == []

    for _ in range(2):                    # two more ticks, 10 s apart: 30 s in all
        svc.tick(clock.advance(10))
    assert store.refused >= 1 and stored(app) == []

    # The store is back. The buffer file is there and intact.
    store.away = False
    assert len(list(store.list("collect/"))) == 1
    transport.quiet()                     # the vendor has nothing new after that poll
    for _ in range(4):
        svc.tick(clock.advance(1000))
    state = svc.state.get(made["id"])
    assert stored(app) == wanted, (
        "the vendor delivered %d events and %d are indexed; pending=%r, the cursor "
        "moved=%r, last_error=%r, health=%r"
        % (len(wanted), len(stored(app)), state.get("pending"), "cursor" in state,
           state.get("last_error"), health_of(api, made["id"]).get("status")))
    assert "pending" not in state and "cursor" in state
    assert health_of(api, made["id"])["status"] == "healthy"


def test_the_run_that_could_not_read_fails_and_the_connection_waits_longer(
        app, api, svc, transport, clock, store):
    """A run that read nothing is not a run that went well: the connection says which
    file it could not read, and tries again later and later, not every ten seconds."""
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    transport.add(200, [okta_event(number) for number in range(3)])
    store.away = True
    waits = []
    for _ in range(5):
        svc.tick(clock.advance(1000))
        waits.append(svc.state.get(made["id"])["next_run_at"] - clock())
    assert waits == [10.0, 20.0, 40.0, 80.0, 160.0]
    state = svc.state.get(made["id"])
    key, = state["pending"]["keys"]
    assert "cursor" not in state and len(transport.requests) == 1   # the vendor: once
    health = health_of(api, made["id"])
    error = health["errors"]["last_error"]
    assert health["status"] == "failing" and error["kind"] == "other"
    assert key in error["message"] and "Trailgrep's own store did not answer" in error["message"]
    assert "Input/output error" in error["message"] and "Nothing is lost" in error["fix"]
    assert health["quality"]["failed_objects_24h"] == 0   # tried again, not given up
    assert health["failed_objects"] == 0                  # nor counted as a file that failed
    assert store.refused == 5                             # one read a run

    store.away = False
    transport.quiet()
    svc.tick(clock.advance(1000))
    assert stored(app) == ["uuid-0", "uuid-1", "uuid-2"]
    assert health_of(api, made["id"])["status"] == "healthy"


def test_a_read_that_breaks_half_way_sends_no_event_twice(
        app, api, svc, transport, clock, store):
    """The store hands the buffer file out and its bytes stop coming after a part of
    it. That is the store as well, and none of the attempts of the file: when the store
    answers again the file is read to its end, every event once."""
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    events = [okta_event(number) for number in range(40)]
    wanted = sorted(event["uuid"] for event in events)
    transport.add(200, events)
    store.away, store.breaks = True, 0.5   # half of the file, then an I/O error
    for _ in range(5):
        svc.tick(clock.advance(1000))
    state = svc.state.get(made["id"])
    assert "cursor" not in state and state["pending"]["keys"]
    assert len(stored(app)) < len(wanted) and len(stored(app)) == len(set(stored(app)))
    assert store.refused == 5              # opened on every run, and never given up
    assert "did not answer" in health_of(api, made["id"])["errors"]["last_error"]["message"]
    store.away = False
    transport.quiet()
    svc.tick(clock.advance(1000))
    assert stored(app) == wanted
    assert "pending" not in svc.state.get(made["id"])
    assert health_of(api, made["id"])["status"] == "healthy"


def test_the_store_is_still_away_after_a_restart(app, api, svc, transport, clock, store):
    """Two services on one data folder, one after the other: the poll that the first
    could not read back is still waiting for the second, and is indexed once."""
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    transport.add(200, [okta_event(number) for number in range(3)])
    store.away = True
    for _ in range(3):
        svc.tick(clock.advance(1000))
    again = ConnectionsService(app, clients=svc.clients)
    app.services["connections"] = again
    for _ in range(3):
        again.tick(clock.advance(1000))
    state = again.state.get(made["id"])
    assert state["pending"]["keys"] and "cursor" not in state and stored(app) == []
    store.away = False
    transport.quiet()
    again.tick(clock.advance(1000))
    assert stored(app) == ["uuid-0", "uuid-1", "uuid-2"]
    assert len(transport.requests) == 2    # the poll, and the one after it was indexed


def test_a_pushed_file_that_could_not_be_read_stays_on_the_list(app, api, svc, clock, store):
    """Nobody can be asked for a pushed event again: its sender was told it is stored."""
    made = api("POST", "/v1/connections", PUSH).json_body()
    path = "/v1/collect/http/%s" % made["receiver"]["id"]
    headers = {"Authorization": "Bearer %s" % made["receiver"]["token"]}
    for number in range(2):
        body = json.dumps({"timestamp": "2026-12-20T11:59:0%dZ" % number, "user": "alice",
                           "message": "hello %d" % number}).encode("utf-8")
        assert api("POST", path, body=body, headers=headers).status == 200
    keys = svc.state.pending(made["id"])
    store.away = True
    for _ in range(5):                    # more runs than a file has attempts
        svc.tick(clock.advance(1000))
    assert svc.state.pending(made["id"]) == keys and app.engine.events("custom-json") == []
    health = health_of(api, made["id"])
    assert health["pending_objects"] == 2 and health["quality"]["failed_objects_24h"] == 0
    assert health["failed_objects"] == 0
    assert "2 file(s) could not be read" in health["errors"]["last_error"]["message"]

    store.away = False
    svc.tick(clock.advance(1000))
    assert sorted(event["message"] for event in app.engine.events("custom-json")) == [
        "hello 0", "hello 1"]
    assert svc.state.pending(made["id"]) == []
    assert health_of(api, made["id"])["status"] == "healthy"


def test_a_streamed_file_that_could_not_be_read_stays_on_the_list(
        app, api, svc, clock, store):
    """The positions of a stream are committed when its events are stored, so the
    stream does not send them again either."""
    stream = stream_readers(svc)
    svc.clients.stream_lister = lambda config: [{"kind": "shard", "name": "shardId-0",
                                                 "open": True}]
    made = api("POST", "/v1/connections", STREAM)
    assert made.status == 201, made.json_body()
    made = made.json_body()
    events = [{"time": "2026-12-20T11:59:%02dZ" % number, "user": "alice", "n": number}
              for number in range(3)]
    stream.put(StreamBatch(events[:2], {"shardId-0": "100"}))
    stream.put(StreamBatch(events[2:], {"shardId-0": "101"}))
    store.away = True
    for _ in range(5):
        svc.tick(clock.advance(1000))
    keys = svc.state.pending(made["id"])
    assert keys and app.engine.events("custom-json") == []
    assert stream.readers[-1].committed[-1] == {"shardId-0": "101"}   # stored, so committed
    health = health_of(api, made["id"])
    assert health["quality"]["failed_objects_24h"] == 0 and health["failed_objects"] == 0

    store.away = False
    svc.tick(clock.advance(1000))
    assert sorted(event["n"] for event in app.engine.events("custom-json")) == [0, 1, 2]
    assert svc.state.pending(made["id"]) == []
    assert health_of(api, made["id"])["status"] == "healthy"


def test_a_buffer_file_that_fails_for_what_it_holds_is_given_up_as_before(
        app, api, svc, clock, store, monkeypatch):
    """Reading it again gives the same, so three attempts are all it gets; the runs the
    store failed in between are none of them."""
    from trailgrep.ingest import pipeline
    from trailgrep.ingest import runner as ingesting

    made = api("POST", "/v1/connections", PUSH).json_body()
    path = "/v1/collect/http/%s" % made["receiver"]["id"]
    headers = {"Authorization": "Bearer %s" % made["receiver"]["token"]}
    body = json.dumps({"timestamp": "2026-12-20T11:59:00Z", "message": "hello"}).encode("utf-8")
    assert api("POST", path, body=body, headers=headers).status == 200
    key, = svc.state.pending(made["id"])
    real = ingesting.process_object

    def damaged(store, info, *args, **kwargs):
        if store.away:
            return real(store, info, *args, **kwargs)
        raise pipeline.ObjectError("cannot read %s: it is damaged" % (info.key,))
    monkeypatch.setattr(ingesting, "process_object", damaged)

    svc.tick(clock.advance(1000))
    svc.tick(clock.advance(1000))          # two attempts are used up
    assert svc.state.pending(made["id"]) == [key]
    store.away = True                      # the store fails for two runs: none is used
    svc.tick(clock.advance(1000))
    svc.tick(clock.advance(1000))
    assert svc.state.pending(made["id"]) == [key]
    assert "did not answer" in health_of(api, made["id"])["errors"]["last_error"]["message"]
    store.away = False
    svc.tick(clock.advance(1000))          # the third attempt
    assert svc.state.pending(made["id"]) == []
    health = health_of(api, made["id"])
    assert health["errors"]["last_error"] is None
    assert health["quality"]["failed_objects_24h"] == 1 and health["status"] == "warning"
    assert health["failed_objects"] == 3   # its three attempts; not the two the store failed
