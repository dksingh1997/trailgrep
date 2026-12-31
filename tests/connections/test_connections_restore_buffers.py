"""Events a push receiver accepted after the last backup, and a restore of that backup.

The page on HTTP push says: "Nothing from a refused request is stored, so the sender
must keep the events until an answer of 200." and "The events are not lost in either
case: they are in storage, and they are indexed."

A request that was answered 200 is a buffer file under `objects/collect/` in the data
directory and one row in the table `pending_objects` of `connections.db`; the
connection's next run, up to ten seconds later, indexes the file and takes the row
away. A restore puts back the `connections.db` of the backup, which has no row for a
file that was written since, and leaves the file where it is. The row was the only
thing that said the file is still to be indexed, and nothing looked under
`objects/collect/` for files that no row names: the events of every request that was
accepted after the backup and not indexed when the server stopped were never indexed.
That is the last seconds before the stop on a healthy server, and everything that came
in while the engine was away. The sender got 200 and has thrown them away.

Now a push connection looks through its folder for files that are on no list, asks the
index which of them it holds, and takes in the others. What tells such a file from one
that a refused request or a killed process left behind is the name of the file: a
buffer file of a request is written under a provisional name and gets its final name
only when it is on the list (`test_connections_refused_restore.py`). Each is still
announced in `connections.db` as well, and the announcement ends when the file is on
the list: that is what a file of an earlier version is told by.

A whole server on a temp data directory with the built-in engine; no socket.
"""

import sqlite3

import pytest

from connections_whole_server import (Caller, Clock, backup, buffer_files, count, held, ok,
                                      provisional_files, push, push_connection, restore,
                                      runs, start)
from trailgrep.connections import landed
from trailgrep.connections.runtime import Written
from trailgrep.connections.state import RuntimeState
from trailgrep.server import restored

INDEX = "app-audit"
DAY = 86400


def before(number):
    return [{"msg": "before the backup %d" % n} for n in range(number)]


def after(number):
    return [{"msg": "after the backup %d" % n} for n in range(number)]


def first_day(app, receiver, clock):
    push(app, receiver, before(3))
    runs(app, clock, 1)
    assert count(app, INDEX) == 3


def test_events_a_push_receiver_accepted_are_indexed_after_a_restore(tmp_path):
    """What a user loses: every pushed event that was accepted after the backup and
    was not indexed yet when the server stopped. The sender was answered 200, the
    file with the events is in the data directory, and after `trailgrep restore` the
    server has to index it."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")

    clock.advance(3600)
    push(app, receiver, after(4))
    waiting = app.services["connections"].state.pending(receiver["id"], 10)
    assert len(waiting) == 1                  # the file of the request, to be indexed
    app.close()                               # the server stops before its next run

    said = restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    caller = Caller(app)
    try:
        runs(app, clock)
        found = count(app, INDEX)
        shown = ok(caller.get("/v1/connections/" + receiver["id"]))
        assert found == 7, (
            "The receiver answered 200 for 7 events (3 before the backup, 4 after it). "
            "After `trailgrep restore` and six runs of the connection the index holds %d. "
            "The file of the 4 events is still in the data directory (%s) and nothing "
            "names it: the connection has %r files waiting and says status=%r (%r). The "
            "restore command said:\n%s"
            % (found, ", ".join(name for name in buffer_files(data)
                                if name.endswith(waiting[0][-20:])),
               app.services["connections"].state.pending(receiver["id"], 10),
               shown.get("status"), shown.get("reason"), said.replace(str(tmp_path), "~")))
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3) + after(4))
    finally:
        app.close()


def test_control_without_a_restore_the_accepted_events_are_indexed(tmp_path):
    """The same steps without the restore: the server is stopped and started again on
    its own databases, and its first run indexes the file that waited."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(3600)
    push(app, receiver, after(4))
    app.close()

    app = start(data, clock)
    try:
        runs(app, clock)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3) + after(4))
    finally:
        app.close()


def test_control_events_that_were_indexed_before_the_stop_are_there_once_after_a_restore(
        tmp_path):
    """The same steps with one run of the connection before the server stops: the 4
    events are in the index, where the restore leaves them. Their file is on no list
    and in no record of the restored database either, and it must not be indexed a
    second time."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(3600)
    push(app, receiver, after(4))
    runs(app, clock, 1)
    assert count(app, INDEX) == 7
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        runs(app, clock)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3) + after(4))
    finally:
        app.close()


def test_the_restore_is_settled_when_the_folder_was_looked_through_and_health_says_it(
        tmp_path):
    """The restore leaves a note with the part `buffers` open. It is settled when the
    connection has looked through its folder, and the connection's health then says
    for a day that a file no list named was taken in: whether its request was
    answered cannot be told from the file."""
    data, clock, logs = tmp_path / "data", Clock(), []
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(3600)
    push(app, receiver, after(4))
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock, logs=logs)
    try:
        store = app.services["connections"].store
        assert restored.waits(store, "buffers")
        runs(app, clock, 2)
        assert not restored.waits(store, "buffers")
        assert count(app, INDEX) == 7
        shown = ok(Caller(app).get("/v1/connections/" + receiver["id"]))
        said = [text for text in shown["health"]["warnings"] if "buffer file" in text]
        assert len(said) == 1 and said[0].startswith("1 buffer file in Trailgrep's store")
        assert "stored twice" in said[0]
        assert any("1 were not in the index and are put on the list" in line
                   for line in logs), logs
        clock.advance(DAY + 60)
        shown = ok(Caller(app).get("/v1/connections/" + receiver["id"]))
        assert not [text for text in shown["health"]["warnings"] if "buffer file" in text]
    finally:
        app.close()


def test_a_file_that_waited_at_the_backup_and_was_indexed_after_it_is_not_indexed_twice(
        tmp_path):
    """The backup is written between a request and the run that indexes it: the
    restored list names the file, and the restored database has no record that it was
    read. The index holds its events, and they stay there once."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    push(app, receiver, after(4))
    backup(data, tmp_path / "night.tar.gz")
    runs(app, clock, 1)
    assert count(app, INDEX) == 7
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        assert len(app.services["connections"].state.pending(receiver["id"], 10)) == 1
        runs(app, clock)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3) + after(4))
        assert app.services["connections"].state.pending(receiver["id"], 10) == []
    finally:
        app.close()


def test_a_request_that_was_at_work_while_the_backup_was_written_is_indexed_after_a_restore(
        tmp_path, monkeypatch):
    """The backup holds the announcement of the request's file and no place on the
    list: the request was answered 200 a moment after it. On the word of that
    announcement alone the file would be one nobody was told of."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    state = app.services["connections"].state
    listing = state.add_pending

    def while_the_backup_is_written(connection_id, keys):
        backup(data, tmp_path / "night.tar.gz")
        return listing(connection_id, keys)
    monkeypatch.setattr(state, "add_pending", while_the_backup_is_written)
    push(app, receiver, after(4))
    monkeypatch.undo()
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        state = app.services["connections"].state
        assert state.pending(receiver["id"], 10) == []
        assert len(state.arrivals(receiver["id"])) == 1
        runs(app, clock)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3) + after(4))
    finally:
        app.close()


def test_events_are_indexed_once_when_the_connections_database_was_lost(tmp_path):
    """No restore and no note: `connections.db` is gone, and the server makes a new
    one. One file of the connection was indexed and one still waited. The first is
    in the index and stays there once; the second is indexed."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    clock.advance(3600)
    push(app, receiver, after(4))
    app.close()
    for path in list(data.glob("connections.db*")):
        path.unlink()

    app = start(data, clock)
    try:
        runs(app, clock)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3) + after(4))
    finally:
        app.close()


def test_a_file_that_a_refused_request_left_behind_is_not_taken_in(tmp_path, monkeypatch):
    """The other state of a file that no list names: the request was answered 503
    and its file could not be removed. Its sender sends the events again, so the look
    of the next process must leave the file alone."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    state = app.services["connections"].state

    def full(connection_id, keys):
        raise sqlite3.OperationalError("database or disk is full")
    monkeypatch.setattr(state, "add_pending", full)
    monkeypatch.setattr(Written, "remove", lambda self: list(self.keys))
    push(app, receiver, after(4), expect=503)
    monkeypatch.undo()
    # The file of the first day, and the one the refused request left: that one never
    # got its final name.
    assert len(buffer_files(data)) == 1 and len(provisional_files(data)) == 1
    app.close()

    app = start(data, clock)
    try:
        runs(app, clock, 2)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3))
        push(app, receiver, after(4))            # the sender sends it again
        runs(app, clock, 2)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3) + after(4))
    finally:
        app.close()


def test_retention_keeps_a_buffer_file_the_restored_database_does_not_name(tmp_path):
    """The file is older than `landed_retention_days` when the server starts on the
    restored database. Before the restore its place on the list kept it; after it
    nothing names it, and retention must not delete it before the connection has
    looked at it. Once it is indexed, retention deletes it as before."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(3600)
    push(app, receiver, after(4))
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    clock.advance(3 * DAY)
    app = start(data, clock, config={"landed_retention_days": 1})
    try:
        svc = app.services["connections"]
        done = landed.sweep(svc, clock())
        # Also the file of the first day: its hour was not over for the look that
        # the backup holds, so the restored database does not call that hour settled.
        assert done["error"] is None and done["removed"] == 0, done
        assert done["kept_pending"] == 2 and len(buffer_files(data)) == 2, done
        runs(app, clock, 2)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3) + after(4))
        # Both are indexed now, and the retention that runs with the service has
        # deleted them since: nothing holds them any more.
        assert buffer_files(data) == []
    finally:
        app.close()


def test_an_announced_object_goes_on_the_list_or_is_given_up_and_never_both():
    """What the look goes by: an object is announced before it is written, the
    announcement ends in the transaction that lists the object, and an object that
    was given up cannot be listed any more, nor any object listed with it."""
    from trailgrep.connections.state import Withdrawn

    state = RuntimeState()
    state.arriving("c1", "k1", 10.0)
    state.arriving("c1", "k2", 10.0)
    assert state.arrivals("c1") == {"k1": 0, "k2": 0}
    state.add_pending("c1", ["k1"])
    assert state.arrivals("c1") == {"k2": 0}
    assert state.pending("c1", 10) == ["k1"]
    assert state.withdraw("c1", ["k2", "k1"]) == ["k2"]
    with pytest.raises(Withdrawn):
        state.add_pending("c1", ["k3", "k2"])
    assert state.pending("c1", 10) == ["k1"]
    assert state.listed("c1", ["k1", "k2", "k3"]) == {"k1"}
