"""A push that was refused, a restore of an older backup, and the sender's retry.

A request that is answered 503 leaves nothing on the connection's list of what waits to
be indexed, and its buffer file is taken out of the store again. When the file cannot
be removed just then it stays in the store. What said that it was a file of a refused
request, and not one that a sender was told is stored, was a row in `connections.db`.
`trailgrep restore` puts back the `connections.db` of the backup, which has no such
row: the look through the folder after the restore took the file for one that was
accepted after the backup and indexed it. The sender had been told 503 and sent the
events again, before or after the restore, so they were in the index twice.

Now the file itself says it. A buffer file of a push request is written under a
provisional name, and gets its final name only when it is on the list, as the last
step before the answer. A file under a provisional name was never accepted, whatever
database the server runs on, and nothing reads it.

A whole server on a temp data directory with the built-in engine; no socket.
"""

import sqlite3

import pytest

from connections_whole_server import (Caller, Clock, backup, buffer_files, count, held, ok,
                                      provisional_files, push, push_connection, restore,
                                      runs, start)
from test_connections_restore_buffers import INDEX, after, before, first_day
from trailgrep.connections import unlisted
from trailgrep.connections.runtime import Written

HOUR = 3600
#: After this long every hour a test wrote into is over for as long as a request may
#: be at work, and a look through the folder is due again.
SETTLED = 2 * HOUR + unlisted.ARRIVING_SECONDS


def stored(data_dir):
    """Every file of events in the data directory, wherever it is and whatever its
    name: under `objects/`, without the folder a store keeps for writes under way."""
    root = data_dir / "objects"
    return sorted(str(path.relative_to(data_dir)) for path in root.rglob("*.ndjson.gz")
                  if path.is_file())


def everything():
    return sorted(event["msg"] for event in before(3) + after(4))


def waiting(app, receiver):
    """How many buffer files the connection's health says wait to be indexed."""
    return ok(Caller(app).get("/v1/connections/%s/health" % receiver["id"]))["pending_objects"]


def refused(app, receiver, monkeypatch, events):
    """A request that is answered 503 because the list cannot be written to, and whose
    file cannot be removed either."""
    state = app.services["connections"].state

    def full(connection_id, keys):
        raise sqlite3.OperationalError("database or disk is full")
    with monkeypatch.context() as patch:
        patch.setattr(state, "add_pending", full)
        patch.setattr(Written, "remove", lambda self: list(self.keys))
        push(app, receiver, events, expect=503)


def nothing_is_left(app, receiver, data, clock):
    """Later, when no request can be at work on a file of that hour any more: the
    files that were never accepted are out of the store, nothing waits, and what the
    index holds has not changed."""
    was = held(app, INDEX)
    clock.advance(SETTLED)
    runs(app, clock, 2)
    assert provisional_files(data) == []
    assert app.services["connections"].state.pending(receiver["id"], 10) == []
    assert waiting(app, receiver) == 0
    assert held(app, INDEX) == was


def refused_then_restored(tmp_path, monkeypatch, retry_before_restore):
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(3600)
    refused(app, receiver, monkeypatch, after(4))
    assert len(stored(data)) == 2             # the file of the refused request is there
    if retry_before_restore:
        push(app, receiver, after(4))         # the sender sends it again, answered 200
        runs(app, clock, 2)
        assert count(app, INDEX) == 7
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        runs(app, clock, 6)
        if not retry_before_restore:
            push(app, receiver, after(4))     # the sender sends it again
            runs(app, clock, 2)
        found = held(app, INDEX)
        assert found == everything(), (
            "The sender held 7 events (3 before the backup, 4 after it), was answered "
            "503 for the 4 and sent them again. The index holds %d events: %s"
            % (len(found), found))
        nothing_is_left(app, receiver, data, clock)
    finally:
        app.close()


def test_a_refused_request_is_stored_once_when_its_retry_comes_after_the_restore(
        tmp_path, monkeypatch):
    """What a user gets: 11 events in the index where 7 were sent. The 4 of the refused
    request are there twice, once from the file nobody was told of."""
    refused_then_restored(tmp_path, monkeypatch, False)


def test_a_refused_request_is_stored_once_when_its_retry_came_before_the_restore(
        tmp_path, monkeypatch):
    refused_then_restored(tmp_path, monkeypatch, True)


def test_a_refused_request_that_is_never_sent_again_is_not_stored_after_a_restore(
        tmp_path, monkeypatch):
    """The sender was told that none were accepted. What it does then is its own
    business: the events of the refused request are not in the index because a
    database was put back."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(3600)
    refused(app, receiver, monkeypatch, after(4))
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        runs(app, clock, 6)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3))
        assert waiting(app, receiver) == 0
        nothing_is_left(app, receiver, data, clock)
    finally:
        app.close()


@pytest.mark.parametrize("restarts", [0, 1, 2])
def test_a_refused_request_is_stored_once_without_a_restore(tmp_path, monkeypatch, restarts):
    """The same without a restore: the process goes on, or is started again once or
    twice before the sender comes back."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    try:
        receiver = push_connection(app)
        first_day(app, receiver, clock)
        clock.advance(3600)
        refused(app, receiver, monkeypatch, after(4))
        for _ in range(restarts):
            app.close()
            app = start(data, clock)
            runs(app, clock, 2)
        runs(app, clock, 2)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3))
        push(app, receiver, after(4))
        runs(app, clock, 2)
        assert held(app, INDEX) == everything()
        nothing_is_left(app, receiver, data, clock)
    finally:
        app.close()


def test_a_refused_request_is_stored_once_after_a_restart_and_then_a_restore(
        tmp_path, monkeypatch):
    """The server ran on its own database for a while after the refusal, and looked
    through the folder with it, before the older one was put back."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(3600)
    refused(app, receiver, monkeypatch, after(4))
    app.close()
    app = start(data, clock)
    runs(app, clock, 2)
    push(app, receiver, after(4))
    runs(app, clock, 2)
    assert held(app, INDEX) == everything()
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        runs(app, clock, 6)
        assert held(app, INDEX) == everything()
        nothing_is_left(app, receiver, data, clock)
    finally:
        app.close()


def test_two_restores_in_a_row_do_not_bring_a_refused_request_back(tmp_path, monkeypatch):
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(3600)
    refused(app, receiver, monkeypatch, after(4))
    app.close()
    for _ in range(2):
        restore(data, tmp_path / "night.tar.gz")
        app = start(data, clock)
        runs(app, clock, 3)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3))
        app.close()
    app = start(data, clock)
    try:
        push(app, receiver, after(4))
        runs(app, clock, 2)
        assert held(app, INDEX) == everything()
    finally:
        app.close()


def test_control_an_accepted_request_is_indexed_after_a_restore_next_to_a_refused_one(
        tmp_path, monkeypatch):
    """Two requests after the backup: one answered 503 whose file stayed, one answered
    200. The restored database names neither file. The accepted one is indexed, once;
    the other is not."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(3600)
    refused(app, receiver, monkeypatch, [{"msg": "refused %d" % n} for n in range(5)])
    push(app, receiver, after(4))
    assert len(buffer_files(data)) == 2 and len(provisional_files(data)) == 1
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        runs(app, clock, 6)
        assert held(app, INDEX) == everything()
        nothing_is_left(app, receiver, data, clock)
        assert len(buffer_files(data)) == 2
    finally:
        app.close()
