"""A buffer file that was put back from a copy goes on where it stopped.

The events of a poll, of a push request and of a stream are written to buffer files and
indexed from them. What was sent of a file is written down for the file as the store
calls it (its etag), and in a folder that name is made of the size and the time the
file was written. A data directory that is copied, or restored from a backup, holds the
same files written at another time: for the store each is another version.

A poll that this version saved says which version of each file it wrote, so what was
sent is carried over to the file as it is now. A poll that the version before saved
does not say it, and neither does the list of pushed and streamed files. For those the
record was not looked for at all: every file was read from its first event, and what
had been indexed before the copy was stored a second time, with no error.

Now what was sent of a buffer file is found by its key, under whatever version it was
written down. A buffer file is written once, under a key of its own, so that record is
a record of the same events.
"""

import json
import os
import sqlite3

import pytest

from connections_conftest import FlakyEngine
from connections_flows import stream_readers
from trailgrep.connections import ConnectionsService
from trailgrep.connections import runner as running
from trailgrep.engine import EngineError
from trailgrep.ingest.state import FileRecord, MemoryFileState, SqliteFileState
from trailgrep.streams.state import StreamBatch

INDEX = "okta-system"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}
PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}
STREAM = {"source_type": "custom:json", "method": "stream", "name": "App stream",
          "config": {"kind": "kinesis", "stream": "app-logs", "region": "us-east-1",
                     "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                     "secret_access_key": "stream-secret-key-EXAMPLE"}}


def okta_event(number, minute=50):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:%02d:00.000Z" % minute,
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice@example.com", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


def batch(*numbers):
    return [okta_event(number) for number in numbers]


def stored(app):
    """The ids of the events the engine holds, in order, with every repeat."""
    return sorted(event["uuid"] for event in app.engine.events(INDEX))


def messages(app):
    return sorted(event["message"] for event in app.engine.events("custom-json"))


def health_of(api, connection_id):
    return api("GET", "/v1/connections/%s/health" % connection_id).json_body()


def said(api, connection_id):
    """What the last run said went wrong; nothing when it went well."""
    error = health_of(api, connection_id)["errors"]["last_error"]
    return (error or {}).get("message") or ""


def per_file(monkeypatch, events):
    """Make a buffer file of a poll hold this many events (they are all of one size)."""
    line = len(json.dumps(okta_event(1), separators=(",", ":")).encode("utf-8")) + 1
    monkeypatch.setattr(running, "MAX_BYTES", line * events)


def run(svc, clock):
    """One run of every connection, late enough for any wait after a failure."""
    svc.tick(clock.advance(1000))


def accept(monkeypatch, requests):
    """Let the engine take this many more requests and refuse every one after them."""
    left = [requests]
    real = FlakyEngine.ingest

    def ingest(self, name, events, *args, **kwargs):
        if left[0] <= 0:
            raise EngineError("engine is down", status=503)
        left[0] -= 1
        return real(self, name, events, *args, **kwargs)

    monkeypatch.setattr(FlakyEngine, "ingest", ingest)
    return left


def etags(svc, keys):
    return [running.object_info(svc.clients.system_store(), key).etag for key in keys]


def put_back(svc, keys, minutes=1):
    """Put every buffer file back from a copy: the same bytes, written later. That is
    what `cp -R` of a data directory, or restoring it from a backup, does."""
    before = etags(svc, keys)
    root = svc.clients.system_store().root
    for key in keys:
        path = os.path.join(root, *key.split("/"))
        was = os.stat(path)
        with open(path, "rb") as handle:
            data = handle.read()
        os.unlink(path)
        with open(path, "wb") as handle:
            handle.write(data)
        os.utime(path, ns=(was.st_atime_ns, was.st_mtime_ns + minutes * 60 * 10 ** 9))
    after = etags(svc, keys)
    assert all(old != new for old, new in zip(before, after))   # other versions, each


def stopped_poll(api, svc, transport, clock, engine, monkeypatch, numbers, requests):
    """A pull connection whose poll is buffered, of which the engine took `requests`
    events (one in each request) before it went down. The engine is up again when
    this returns: `(connection id, keys of the buffer files)`."""
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    transport.add(200, batch(*numbers))
    engine.down = True
    svc.tick(clock.advance(10))
    engine.down = False
    transport.quiet(batch(*numbers))
    svc.worker.live(made["id"]).runner.batch_events = 1
    left = accept(monkeypatch, requests)
    run(svc, clock)
    left[0] = 10 ** 6
    state = svc.state.get(made["id"])
    assert "cursor" not in state
    return made["id"], list(state["pending"]["keys"])


def as_the_version_before_saved_it(svc, connection_id):
    """The version before wrote down the keys of a poll's buffer files, and not what
    the store called them or which events they hold."""
    def change(state):
        state["pending"].pop("files", None)
    svc.state.mutate(connection_id, change)


def whole(svc, connection_id):
    state = svc.state.get(connection_id)
    assert "pending" not in state and "refetch" not in state
    assert state["cursor"]["value"] is not None
    return state


# -- a poll ---------------------------------------------------------------------------------


def test_a_poll_of_the_version_before_whose_files_were_put_back_is_stored_once(
        app, api, svc, transport, clock, engine, monkeypatch):
    """Three events in three files; the first is indexed when the server stops. The
    data directory is copied and this version is started on the copy."""
    per_file(monkeypatch, 1)
    connection_id, keys = stopped_poll(api, svc, transport, clock, engine, monkeypatch,
                                       [1, 2, 3], 1)
    assert len(keys) == 3 and stored(app) == ["uuid-1"]
    as_the_version_before_saved_it(svc, connection_id)
    put_back(svc, keys)
    heard = []
    for _ in range(3):
        run(svc, clock)
        heard.append(said(api, connection_id))
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3"], (
        "the index holds %r; the runs said %r" % (stored(app), heard))
    assert heard == ["", "", ""]
    assert whole(svc, connection_id)["events_total"] == 3
    asked = [request.url for request in transport.requests]
    assert asked.count(asked[0]) == 1      # the vendor is not asked for the poll again


def test_the_same_poll_with_its_files_as_they_were_left_is_stored_once(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = stopped_poll(api, svc, transport, clock, engine, monkeypatch,
                                       [1, 2, 3], 1)
    as_the_version_before_saved_it(svc, connection_id)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3"] and said(api, connection_id) == ""
    whole(svc, connection_id)


def test_a_poll_of_this_version_whose_files_were_put_back_is_stored_once(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = stopped_poll(api, svc, transport, clock, engine, monkeypatch,
                                       [1, 2, 3], 1)
    put_back(svc, keys)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3"] and said(api, connection_id) == ""
    whole(svc, connection_id)


@pytest.mark.parametrize("old", [True, False], ids=["version-before", "this-version"])
def test_a_file_of_a_poll_indexed_in_part_and_put_back_goes_on_where_it_stopped(
        app, api, svc, transport, clock, engine, monkeypatch, old):
    """Two files of three events; two events of the first are indexed at the stop."""
    per_file(monkeypatch, 3)
    connection_id, keys = stopped_poll(api, svc, transport, clock, engine, monkeypatch,
                                       [1, 2, 3, 4, 5, 6], 2)
    assert len(keys) == 2 and stored(app) == ["uuid-1", "uuid-2"]
    if old:
        as_the_version_before_saved_it(svc, connection_id)
    put_back(svc, keys)
    run(svc, clock)
    assert stored(app) == ["uuid-%d" % number for number in range(1, 7)]
    assert said(api, connection_id) == ""
    assert whole(svc, connection_id)["events_total"] == 6


@pytest.mark.parametrize("old", [True, False], ids=["version-before", "this-version"])
def test_files_of_a_poll_that_were_put_back_twice_are_stored_once(
        app, api, svc, transport, clock, engine, monkeypatch, old):
    """A copy of a copy; and between the two the engine took one more event, so what
    was sent is written down under two versions of a file."""
    per_file(monkeypatch, 3)
    connection_id, keys = stopped_poll(api, svc, transport, clock, engine, monkeypatch,
                                       [1, 2, 3, 4, 5, 6], 1)
    if old:
        as_the_version_before_saved_it(svc, connection_id)
    put_back(svc, keys)
    left = accept(monkeypatch, 1)
    run(svc, clock)                        # one more event, under the second version
    assert stored(app) == ["uuid-1", "uuid-2"]
    if old:
        as_the_version_before_saved_it(svc, connection_id)
    put_back(svc, keys, minutes=2)
    left[0] = 10 ** 6
    run(svc, clock)
    assert stored(app) == ["uuid-%d" % number for number in range(1, 7)]
    assert whole(svc, connection_id)["events_total"] == 6


def test_a_poll_put_back_on_a_server_that_was_restarted_is_stored_once(
        app, api, svc, transport, clock, engine, monkeypatch):
    """The new server is another process: nothing it knows of the poll is in memory."""
    per_file(monkeypatch, 1)
    connection_id, keys = stopped_poll(api, svc, transport, clock, engine, monkeypatch,
                                       [1, 2, 3], 2)
    as_the_version_before_saved_it(svc, connection_id)
    put_back(svc, keys)
    again = ConnectionsService(app, clients=svc.clients)
    app.services["connections"] = again
    again.tick(clock.advance(1000))
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3"]
    whole(again, connection_id)


def test_a_file_of_a_poll_of_the_version_before_that_was_indexed_and_lost_is_not_missed(
        app, api, svc, transport, clock, engine, monkeypatch):
    """The poll does not say what the store called the file, so what is on record for
    it is found by its key: it was indexed to its end, and nobody needs it."""
    per_file(monkeypatch, 1)
    connection_id, keys = stopped_poll(api, svc, transport, clock, engine, monkeypatch,
                                       [1, 2, 3], 1)
    as_the_version_before_saved_it(svc, connection_id)
    svc.clients.system_store().delete(keys[0])
    heard = []
    for _ in range(3):
        run(svc, clock)
        heard.append(said(api, connection_id))
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3"], (
        "the index holds %r; the runs said %r" % (stored(app), heard))
    assert heard == ["", "", ""]
    whole(svc, connection_id)
    asked = [request.url for request in transport.requests]
    assert asked.count(asked[0]) == 1      # the vendor is not asked for the poll again


def test_a_file_of_such_a_poll_indexed_in_part_and_lost_is_said_to_be_stored_twice(
        app, api, svc, transport, clock, engine, monkeypatch):
    """Which events the file held is not written down and cannot be read from a file
    that is gone, so the vendor's answer is indexed whole. The run says how many
    events that stores twice; before, it said nothing."""
    per_file(monkeypatch, 3)
    connection_id, keys = stopped_poll(api, svc, transport, clock, engine, monkeypatch,
                                       [1, 2, 3, 4, 5, 6], 2)
    as_the_version_before_saved_it(svc, connection_id)
    svc.clients.system_store().delete(keys[0])
    run(svc, clock)
    heard = said(api, connection_id)
    assert "2 events of that poll are indexed and cannot be told apart" in heard, heard
    assert "stored twice" in heard
    run(svc, clock)
    assert stored(app) == sorted(["uuid-1", "uuid-2"]
                                 + ["uuid-%d" % number for number in range(1, 7)])


# -- a pushed and a streamed file -----------------------------------------------------------


def pushed_in_part(app, api, svc, clock, engine, monkeypatch):
    """A push connection with one buffer file of three events, of which the engine has
    the first: `(connection id, key)`."""
    made = api("POST", "/v1/connections", PUSH).json_body()
    body = "".join(json.dumps({"timestamp": "2026-12-20T11:59:0%dZ" % number,
                               "message": "hello %d" % number}) + "\n"
                   for number in range(3)).encode("utf-8")
    reply = api("POST", "/v1/collect/http/%s" % made["receiver"]["id"], body=body,
                headers={"Authorization": "Bearer %s" % made["receiver"]["token"]})
    assert reply.status == 200
    key, = svc.state.pending(made["id"])
    engine.down = True
    svc.tick(clock.advance(10))            # looked at; the engine took nothing
    engine.down = False
    svc.worker.live(made["id"]).runner.batch_events = 1
    left = accept(monkeypatch, 1)
    run(svc, clock)
    left[0] = 10 ** 6
    assert messages(app) == ["hello 0"] and svc.state.pending(made["id"]) == [key]
    return made["id"], key


def as_the_version_before_listed_it(svc, connection_id):
    """The version before kept the keys of what waits, and not what the store called
    each file."""
    svc.state._db.execute("UPDATE pending_objects SET etag = NULL WHERE id = ?",
                          (connection_id,))
    assert svc.state.pending_etags(connection_id) == {}


@pytest.mark.parametrize("old", [True, False], ids=["version-before", "this-version"])
def test_a_pushed_file_indexed_in_part_and_put_back_goes_on_where_it_stopped(
        app, api, svc, clock, engine, monkeypatch, old):
    connection_id, key = pushed_in_part(app, api, svc, clock, engine, monkeypatch)
    if old:
        as_the_version_before_listed_it(svc, connection_id)
    put_back(svc, [key])
    run(svc, clock)
    assert messages(app) == ["hello 0", "hello 1", "hello 2"]
    assert svc.state.pending(connection_id) == [] and said(api, connection_id) == ""
    assert health_of(api, connection_id)["status"] == "healthy"


@pytest.mark.parametrize("old", [True, False], ids=["version-before", "this-version"])
def test_a_pushed_file_that_is_indexed_and_still_on_the_list_is_not_indexed_again(
        app, api, svc, clock, monkeypatch, old):
    """The list could not be written to when the file was indexed, so the file is
    still on it when the data directory is copied."""
    made = api("POST", "/v1/connections", PUSH).json_body()
    for number in range(2):
        body = json.dumps({"timestamp": "2026-12-20T11:59:0%dZ" % number,
                           "message": "hello %d" % number}).encode("utf-8")
        assert api("POST", "/v1/collect/http/%s" % made["receiver"]["id"], body=body,
                   headers={"Authorization": "Bearer %s" % made["receiver"]["token"]}
                   ).status == 200
    keys = svc.state.pending(made["id"])

    def remove_pending(connection_id, keys):
        raise sqlite3.OperationalError("database is locked")
    with monkeypatch.context() as patch:
        patch.setattr(svc.state, "remove_pending", remove_pending)
        svc.tick(clock.advance(10))        # indexed; the list could not be written to
    assert messages(app) == ["hello 0", "hello 1"] and svc.state.pending(made["id"]) == keys
    if old:
        as_the_version_before_listed_it(svc, made["id"])
    put_back(svc, keys)
    for _ in range(2):
        run(svc, clock)
    assert messages(app) == ["hello 0", "hello 1"]
    assert svc.state.pending(made["id"]) == []
    assert health_of(api, made["id"])["status"] == "healthy"


def test_a_pushed_file_of_the_version_before_that_was_indexed_and_lost_is_not_a_failed_file(
        app, api, svc, clock, monkeypatch):
    """The list of the version before does not say what the store called the file. It
    was indexed to its end, could not be taken off the list, and is lost: the record
    of its key says that it is done."""
    made = api("POST", "/v1/connections", PUSH).json_body()
    body = json.dumps({"timestamp": "2026-12-20T11:59:00Z", "message": "hello 0"})
    assert api("POST", "/v1/collect/http/%s" % made["receiver"]["id"],
               body=body.encode("utf-8"),
               headers={"Authorization": "Bearer %s" % made["receiver"]["token"]}
               ).status == 200
    key, = svc.state.pending(made["id"])

    def remove_pending(connection_id, keys):
        raise sqlite3.OperationalError("database is locked")
    with monkeypatch.context() as patch:
        patch.setattr(svc.state, "remove_pending", remove_pending)
        svc.tick(clock.advance(10))        # indexed; the list could not be written to
    assert messages(app) == ["hello 0"] and svc.state.pending(made["id"]) == [key]
    as_the_version_before_listed_it(svc, made["id"])
    svc.clients.system_store().delete(key)
    heard = []
    for _ in range(running.GONE_ATTEMPTS + 1):
        run(svc, clock)
        heard.append(said(api, made["id"]))
    assert heard == [""] * (running.GONE_ATTEMPTS + 1)
    assert svc.state.pending(made["id"]) == [] and messages(app) == ["hello 0"]
    health = health_of(api, made["id"])
    assert health["status"] == "healthy" and health["quality"]["failed_objects_24h"] == 0
    assert not svc.state.get(made["id"]).get("failed_objects")


def test_a_streamed_file_indexed_in_part_and_put_back_goes_on_where_it_stopped(
        app, api, svc, clock, engine, monkeypatch):
    stream = stream_readers(svc)
    svc.clients.stream_lister = lambda config: [{"kind": "shard", "name": "shardId-0",
                                                 "open": True}]
    made = api("POST", "/v1/connections", STREAM).json_body()
    events = [{"time": "2026-12-20T11:59:%02dZ" % number, "user": "alice", "n": number}
              for number in range(3)]
    stream.put(StreamBatch(events, {"shardId-0": "100"}))
    engine.down = True
    svc.tick(clock.advance(10))            # read and stored; the engine took nothing
    engine.down = False
    key, = svc.state.pending(made["id"])
    svc.worker.live(made["id"]).runner.batch_events = 1
    left = accept(monkeypatch, 1)
    run(svc, clock)
    left[0] = 10 ** 6
    numbers = lambda: sorted(event["n"] for event in app.engine.events("custom-json"))
    assert numbers() == [0] and svc.state.pending(made["id"]) == [key]
    put_back(svc, [key])
    run(svc, clock)
    assert numbers() == [0, 1, 2] and svc.state.pending(made["id"]) == []


def test_a_pushed_file_that_was_never_indexed_is_read_from_its_start_as_before(
        app, api, svc, clock, engine, monkeypatch):
    made = api("POST", "/v1/connections", PUSH).json_body()
    body = json.dumps({"timestamp": "2026-12-20T11:59:00Z", "message": "hello 0"})
    assert api("POST", "/v1/collect/http/%s" % made["receiver"]["id"],
               body=body.encode("utf-8"),
               headers={"Authorization": "Bearer %s" % made["receiver"]["token"]}
               ).status == 200
    key, = svc.state.pending(made["id"])
    engine.down = True
    svc.tick(clock.advance(10))
    engine.down = False
    put_back(svc, [key])
    run(svc, clock)
    assert messages(app) == ["hello 0"] and svc.state.pending(made["id"]) == []


# -- the record of what was sent, by key ----------------------------------------------------


@pytest.mark.parametrize("make", [lambda path: MemoryFileState(),
                                  lambda path: SqliteFileState(path)],
                         ids=["memory", "sqlite"])
def test_the_records_of_one_file_are_found_under_every_version(tmp_path, make):
    state = make(str(tmp_path / "files.db"))
    state.put(FileRecord(rule_id="r1", key="a", etag="1", status="done", events=3))
    state.put(FileRecord(rule_id="r1", key="a", etag="2", status="partial", events=1,
                         pending={"receipt": "x"}))
    state.put(FileRecord(rule_id="r1", key="ab", etag="1", status="done", events=9))
    state.put(FileRecord(rule_id="r2", key="a", etag="1", status="done", events=7))
    found = sorted((record.etag, record.status, record.events, record.pending)
                   for record in state.versions("r1", "a"))
    assert found == [("1", "done", 3, None), ("2", "partial", 1, {"receipt": "x"})]
    assert state.versions("r1", "b") == [] and state.versions("r3", "a") == []
