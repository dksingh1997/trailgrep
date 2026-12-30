"""A pushed or streamed buffer file that was indexed and then lost.

A buffer file of a push or a stream connection stays on the list of what waits until it
is indexed, and is taken off the list after that. A run that stopped between the two,
or a list that could not be written to, left a file on the list that was indexed to its
end. When such a file then went from the store (a lifecycle rule, a person), the next
runs took it for a file whose events were never indexed: they failed, and after three
of them the file was given up and counted as a failed file whose events have to be sent
again, although every event of it was searchable.

Now the list keeps, with each file, what the store called it when it was first looked
at. The file state is kept by that name, so it tells of a file that is gone whether it
was indexed to its end, and such a file is taken off the list without a word. The
column is added to a list that an earlier version made.
"""

import json
import sqlite3

import pytest

from connections_conftest import FlakyEngine
from connections_flows import stream_readers
from trailgrep.connections import ConnectionsService
from trailgrep.connections import runner as running
from trailgrep.connections.state import RuntimeState
from trailgrep.engine import EngineError
from trailgrep.streams.state import StreamBatch

PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}
STREAM = {"source_type": "custom:json", "method": "stream", "name": "App stream",
          "config": {"kind": "kinesis", "stream": "app-logs", "region": "us-east-1",
                     "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                     "secret_access_key": "stream-secret-key-EXAMPLE"}}
#: The list as an earlier version made it.
OLD_TABLE = ("CREATE TABLE pending_objects (seq INTEGER PRIMARY KEY AUTOINCREMENT, "
             "id TEXT NOT NULL, key TEXT NOT NULL, UNIQUE (id, key))")


class Killed(BaseException):
    """The process is killed at a step: no `except Exception` of the product sees it."""


def health_of(api, connection_id):
    return api("GET", "/v1/connections/%s/health" % connection_id).json_body()


def messages(app):
    return sorted(event["message"] for event in app.engine.events("custom-json"))


def push(api, made, count):
    path = "/v1/collect/http/%s" % made["receiver"]["id"]
    headers = {"Authorization": "Bearer %s" % made["receiver"]["token"]}
    for number in range(count):
        body = json.dumps({"timestamp": "2026-12-20T11:59:0%dZ" % number, "user": "alice",
                           "message": "hello %d" % number}).encode("utf-8")
        assert api("POST", path, body=body, headers=headers).status == 200


@pytest.fixture
def pushed(api, svc):
    """A push connection with two requests stored and not indexed:
    `(connection id, keys of the two buffer files)`."""
    made = api("POST", "/v1/connections", PUSH).json_body()
    push(api, made, 2)
    keys = svc.state.pending(made["id"])
    assert len(keys) == 2
    return made["id"], keys


def stop_the_removal(svc, monkeypatch, error):
    """The list cannot be written to when the indexed files are taken off it."""
    def remove_pending(connection_id, keys):
        raise error
    monkeypatch.setattr(svc.state, "remove_pending", remove_pending)


def test_a_pushed_file_that_was_indexed_and_then_lost_is_not_a_failed_file(
        app, api, svc, clock, pushed, monkeypatch):
    connection_id, keys = pushed
    stop_the_removal(svc, monkeypatch, sqlite3.OperationalError("database is locked"))
    svc.tick(clock.advance(10))            # indexed; the list could not be written to
    monkeypatch.undo()
    assert messages(app) == ["hello 0", "hello 1"]
    assert svc.state.pending(connection_id) == keys
    assert health_of(api, connection_id)["errors"]["last_error"]

    svc.clients.system_store().delete(keys[0])      # a lifecycle rule, a person
    for _ in range(running.GONE_ATTEMPTS + 1):
        svc.tick(clock.advance(1000))
    state = svc.state.get(connection_id)
    health = health_of(api, connection_id)
    assert svc.state.pending(connection_id) == []
    assert "failed_objects" not in state and "gone_buffers" not in state, state
    assert health["errors"]["last_error"] is None
    assert health["quality"]["failed_objects_24h"] == 0 and health["status"] == "healthy"
    assert messages(app) == ["hello 0", "hello 1"]   # and nothing a second time


def test_a_run_killed_between_indexing_and_the_list_leaves_no_failed_file(
        app, api, svc, clock, pushed, monkeypatch):
    connection_id, keys = pushed
    stop_the_removal(svc, monkeypatch, Killed())
    with pytest.raises(Killed):
        svc.tick(clock.advance(10))
    monkeypatch.undo()
    for key in keys:                       # both are gone when the server is back
        svc.clients.system_store().delete(key)
    again = ConnectionsService(app, clients=svc.clients)
    app.services["connections"] = again
    for _ in range(running.GONE_ATTEMPTS + 1):
        again.tick(clock.advance(1000))
    assert again.state.pending(connection_id) == []
    assert "failed_objects" not in again.state.get(connection_id)
    assert health_of(api, connection_id)["status"] == "healthy"
    assert messages(app) == ["hello 0", "hello 1"]


def test_a_streamed_file_that_was_indexed_and_then_lost_is_not_a_failed_file(
        app, api, svc, clock, monkeypatch):
    stream = stream_readers(svc)
    svc.clients.stream_lister = lambda config: [{"kind": "shard", "name": "shardId-0",
                                                 "open": True}]
    made = api("POST", "/v1/connections", STREAM).json_body()
    events = [{"time": "2026-12-20T11:59:%02dZ" % number, "user": "alice", "n": number}
              for number in range(3)]
    stream.put(StreamBatch(events, {"shardId-0": "100"}))
    stop_the_removal(svc, monkeypatch, sqlite3.OperationalError("database is locked"))
    svc.tick(clock.advance(10))
    monkeypatch.undo()
    key, = svc.state.pending(made["id"])
    assert sorted(event["n"] for event in app.engine.events("custom-json")) == [0, 1, 2]

    svc.clients.system_store().delete(key)
    for _ in range(running.GONE_ATTEMPTS + 1):
        svc.tick(clock.advance(1000))
    assert svc.state.pending(made["id"]) == []
    assert "failed_objects" not in svc.state.get(made["id"])
    assert health_of(api, made["id"])["status"] == "healthy"
    assert sorted(event["n"] for event in app.engine.events("custom-json")) == [0, 1, 2]


def test_a_file_that_was_looked_at_and_not_indexed_is_still_a_lost_file(
        app, api, svc, clock, engine, pushed):
    """What the store called it is written down at the first look. That alone says
    nothing: only a file that was indexed to its end is not missed."""
    connection_id, keys = pushed
    engine.down = True
    svc.tick(clock.advance(10))            # looked at; the engine took nothing
    engine.down = False
    assert sorted(svc.state.pending_etags(connection_id)) == sorted(keys)
    svc.clients.system_store().delete(keys[0])
    for _ in range(running.GONE_ATTEMPTS):
        svc.tick(clock.advance(1000))
    error = health_of(api, connection_id)["errors"]["last_error"]
    assert "given up" in error["message"] and keys[0] in error["message"]
    assert svc.state.get(connection_id)["failed_objects"] == 1
    assert messages(app) == ["hello 1"]


def test_a_file_indexed_in_part_and_then_lost_is_still_a_lost_file(
        app, api, svc, clock, engine, monkeypatch):
    """One event of three is indexed when the engine goes down, and then the file is
    gone. It is not done: the run says so, and the event that is indexed stays once."""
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
    left = [1]                             # the engine takes one more request
    real = FlakyEngine.ingest

    def ingest(self, name, events, *args, **kwargs):
        if left[0] <= 0:
            raise EngineError("engine is down", status=503)
        left[0] -= 1
        return real(self, name, events, *args, **kwargs)
    monkeypatch.setattr(FlakyEngine, "ingest", ingest)
    svc.tick(clock.advance(1000))
    monkeypatch.undo()
    assert messages(app) == ["hello 0"] and svc.state.pending(made["id"]) == [key]

    svc.clients.system_store().delete(key)
    for _ in range(running.GONE_ATTEMPTS):
        svc.tick(clock.advance(1000))
    error = health_of(api, made["id"])["errors"]["last_error"]
    assert "given up" in error["message"] and key in error["message"]
    assert svc.state.pending(made["id"]) == []
    assert svc.state.get(made["id"])["failed_objects"] == 1
    assert messages(app) == ["hello 0"]    # and nothing of it a second time


# -- the list itself ---------------------------------------------------------------------

def old_list(path, rows):
    """A state database whose list of waiting files is of an earlier version."""
    db = sqlite3.connect(str(path))
    db.execute(OLD_TABLE)
    db.executemany("INSERT INTO pending_objects (id, key) VALUES (?, ?)", rows)
    db.commit()
    db.close()


def columns(path):
    db = sqlite3.connect(str(path))
    try:
        return [row[1] for row in db.execute("PRAGMA table_info(pending_objects)")]
    finally:
        db.close()


def test_a_list_of_an_earlier_version_opens_and_keeps_its_files(tmp_path):
    path = tmp_path / "connections.db"
    rows = [("conn_a", "collect/a/3.gz"), ("conn_a", "collect/a/1.gz"),
            ("conn_b", "collect/b/1.gz"), ("conn_a", "collect/a/2.gz")]
    old_list(path, rows)
    assert columns(path) == ["seq", "id", "key"]

    state = RuntimeState(str(path))
    assert columns(path) == ["seq", "id", "key", "etag"]
    # Every file is there, in the order it was written, and none has a name yet.
    assert state.pending("conn_a") == ["collect/a/3.gz", "collect/a/1.gz", "collect/a/2.gz"]
    assert state.pending("conn_b") == ["collect/b/1.gz"] and state.pending_count("conn_a") == 3
    assert sorted(state.all_pending()) == sorted(key for _, key in rows)
    assert state.pending_etags("conn_a") == {}

    state.note_pending("conn_a", {"collect/a/1.gz": "5-1a", "collect/zz/none.gz": "9-9"})
    state.add_pending("conn_a", ["collect/a/4.gz", "collect/a/1.gz"])
    assert state.pending_etags("conn_a") == {"collect/a/1.gz": "5-1a"}
    assert state.pending("conn_a")[-1] == "collect/a/4.gz" and state.pending_count("conn_a") == 4
    state.remove_pending("conn_a", ["collect/a/1.gz"])
    assert state.pending_etags("conn_a") == {}

    # Opened again, and by a second process at the same time: nothing is added twice.
    again = RuntimeState(str(path))
    assert columns(path) == ["seq", "id", "key", "etag"]
    assert again.pending("conn_a") == ["collect/a/3.gz", "collect/a/2.gz", "collect/a/4.gz"]
    again.note_pending("conn_b", {"collect/b/1.gz": "7-2b"})
    assert state.pending_etags("conn_b") == {"collect/b/1.gz": "7-2b"}


def test_an_earlier_version_still_reads_and_writes_the_list(tmp_path):
    """A server that is put back to the version before: its statements name the two
    columns it knows, and the third takes no value."""
    path = tmp_path / "connections.db"
    state = RuntimeState(str(path))
    state.add_pending("conn_a", ["collect/a/1.gz"])
    state.note_pending("conn_a", {"collect/a/1.gz": "5-1a"})
    db = sqlite3.connect(str(path))
    db.execute("INSERT OR IGNORE INTO pending_objects (id, key) VALUES (?, ?)",
               ("conn_a", "collect/a/2.gz"))
    db.commit()
    assert [row[0] for row in db.execute(
        "SELECT key FROM pending_objects WHERE id = ? ORDER BY seq LIMIT ?",
        ("conn_a", 500))] == ["collect/a/1.gz", "collect/a/2.gz"]
    db.execute("DELETE FROM pending_objects WHERE id = ? AND key = ?",
               ("conn_a", "collect/a/1.gz"))
    db.commit()
    db.close()
    assert state.pending("conn_a") == ["collect/a/2.gz"] and state.pending_etags("conn_a") == {}


def test_a_new_list_and_one_in_memory_have_the_column(tmp_path):
    path = tmp_path / "connections.db"
    RuntimeState(str(path))
    assert columns(path) == ["seq", "id", "key", "etag"]
    state = RuntimeState()
    state.add_pending("conn_a", ["collect/a/1.gz", ""])
    state.note_pending("conn_a", {"collect/a/1.gz": "", "": "1-1"})   # nothing to write
    assert state.pending_etags("conn_a") == {}
    state.note_pending("conn_a", {"collect/a/1.gz": "5-1a"})
    state.note_pending("conn_a", {"collect/a/1.gz": "6-2b"})          # written again
    assert state.pending_etags("conn_a") == {"collect/a/1.gz": "6-2b"}
    assert state.pending_etags("conn_a", limit=0) == {}
