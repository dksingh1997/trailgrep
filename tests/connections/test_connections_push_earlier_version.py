"""Buffer files that an earlier version wrote, under the version that came after it.

Before a pushed buffer file had a provisional name, it was written under its own key
under `collect/` at once. What told a file of a request that was never accepted from
one that was is in `connections.db`: the file was announced before it was written,
the announcement ended when the file was put on the list, and a refused request whose
file could not be removed was written down as given up.

Such files are in the data directory of every server that is upgraded. What must hold
for them: a file that was accepted is indexed once, on the server's own database and
on one that a restore put back. A file that was never accepted is not indexed, and
the new version takes it out of the store while its own database still says what it
is: after that no restore, of however old a backup, can bring its events in.

The earlier version is the receiver of this one with the two steps taken away that
it did not have. A whole server on a temp data directory; no socket.
"""

import sqlite3

import pytest

from connections_whole_server import (Clock, backup, buffer_files, held, provisional_files,
                                      push, push_connection, restore, runs, start)
from test_connections_refused_restore import SETTLED, everything, waiting
from test_connections_restore_buffers import INDEX, after, before, first_day
from trailgrep.connections import runtime
from trailgrep.connections.runtime import Written
from trailgrep.connections.state import GIVEN_UP


class Killed(BaseException):
    """The process is killed at a step: no `except Exception` of the product sees it."""


def earlier_version(patch):
    """From now on a request is kept as the earlier version kept it: its buffer file
    is written under its own key, and there is no step that makes it final."""
    patch.setattr(runtime, "provisional_key", lambda key: key)
    patch.setattr(Written, "finish", lambda self: None)


def accepted_by_it(app, receiver, monkeypatch, events):
    with monkeypatch.context() as patch:
        earlier_version(patch)
        push(app, receiver, events)


def refused_by_it(app, receiver, monkeypatch, events):
    """Answered 503 because the list could not be written to; the file could not be
    removed, and is written down as given up."""
    state = app.services["connections"].state

    def full(connection_id, keys):
        raise sqlite3.OperationalError("database or disk is full")
    with monkeypatch.context() as patch:
        earlier_version(patch)
        patch.setattr(state, "add_pending", full)
        patch.setattr(Written, "remove", lambda self: list(self.keys))
        push(app, receiver, events, expect=503)
    assert set(state.arrivals(receiver["id"]).values()) == {GIVEN_UP}


def killed_in_it(app, receiver, monkeypatch, events):
    """Its process was gone when the file was written and not on the list: the file
    is announced, and nothing more is known of it."""
    state = app.services["connections"].state

    def gone(connection_id, keys):
        raise Killed()
    with monkeypatch.context() as patch:
        earlier_version(patch)
        patch.setattr(state, "add_pending", gone)
        with pytest.raises(Killed):
            push(app, receiver, events)
    assert set(state.arrivals(receiver["id"]).values()) == {0}


def upgraded(tmp_path, monkeypatch, request_of_it):
    """A server of the earlier version: three events indexed, a backup, and then one
    more request an hour later. It is stopped, and the data directory is what the new
    version starts on."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    with monkeypatch.context() as patch:
        earlier_version(patch)
        first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(3600)
    request_of_it(app, receiver, monkeypatch, after(4))
    # Every file is under its own key, as that version wrote it.
    assert len(buffer_files(data)) == 2 and provisional_files(data) == []
    app.close()
    return data, clock, receiver


def test_a_file_the_earlier_version_accepted_is_indexed_once(tmp_path, monkeypatch):
    data, clock, receiver = upgraded(tmp_path, monkeypatch, accepted_by_it)
    app = start(data, clock)
    try:
        runs(app, clock, 3)
        assert held(app, INDEX) == everything()
        clock.advance(SETTLED)
        runs(app, clock, 2)
        assert held(app, INDEX) == everything() and len(buffer_files(data)) == 2
    finally:
        app.close()


def test_a_file_the_earlier_version_accepted_is_indexed_once_after_a_restore(
        tmp_path, monkeypatch):
    data, clock, receiver = upgraded(tmp_path, monkeypatch, accepted_by_it)
    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        runs(app, clock, 6)
        assert held(app, INDEX) == everything()
        clock.advance(SETTLED)
        runs(app, clock, 2)
        assert held(app, INDEX) == everything() and len(buffer_files(data)) == 2
    finally:
        app.close()


@pytest.mark.parametrize("late", [False, True])
def test_a_request_under_way_at_the_backup_of_the_earlier_version_is_indexed_once(
        tmp_path, monkeypatch, late):
    """The backup holds the announcement of the file and no place on the list; the
    earlier version answered 200 a moment after it. A restore that comes late finds
    the announcement as old as one of a killed request: it came back with the
    database, so it says nothing, and the file is asked about like any other."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    state = app.services["connections"].state
    listing = state.add_pending
    with monkeypatch.context() as patch:
        earlier_version(patch)
        first_day(app, receiver, clock)
        clock.advance(3600)

        def while_the_backup_is_written(connection_id, keys):
            backup(data, tmp_path / "night.tar.gz")
            return listing(connection_id, keys)
        patch.setattr(state, "add_pending", while_the_backup_is_written)
        push(app, receiver, after(4))
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    if late:
        clock.advance(SETTLED)
    app = start(data, clock)
    try:
        runs(app, clock, 6)
        assert held(app, INDEX) == everything() and len(buffer_files(data)) == 2
    finally:
        app.close()


@pytest.mark.parametrize("left_by", [refused_by_it, killed_in_it])
def test_what_the_earlier_version_left_of_a_request_it_never_accepted_is_removed(
        tmp_path, monkeypatch, left_by):
    """The new version runs on the database the earlier one wrote. The file is not
    indexed, as before; and it is taken out of the store, which is new."""
    data, clock, receiver = upgraded(tmp_path, monkeypatch, left_by)
    app = start(data, clock)
    try:
        runs(app, clock, 3)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3))
        assert waiting(app, receiver) == 0
        clock.advance(SETTLED)
        runs(app, clock, 2)
        assert len(buffer_files(data)) == 1 and provisional_files(data) == []
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3))
        push(app, receiver, after(4))               # the sender sends it again
        runs(app, clock, 2)
        assert held(app, INDEX) == everything()
    finally:
        app.close()


@pytest.mark.parametrize("left_by", [refused_by_it, killed_in_it])
def test_a_restore_after_the_new_version_has_looked_does_not_bring_such_a_file_in(
        tmp_path, monkeypatch, left_by):
    """The case that stored events twice. Once the new version has looked through
    the folder with the database that knows the file, the file is gone, and a backup
    from before the request has nothing to find."""
    data, clock, receiver = upgraded(tmp_path, monkeypatch, left_by)
    app = start(data, clock)
    clock.advance(SETTLED)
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
        clock.advance(SETTLED)
        runs(app, clock, 2)
        assert held(app, INDEX) == everything()
    finally:
        app.close()


def test_a_refused_file_of_the_earlier_version_is_removed_at_the_first_look(
        tmp_path, monkeypatch):
    """It is written down as given up, so no request is at work on it: the first run
    of the new version removes it, and a restore right after finds nothing."""
    data, clock, receiver = upgraded(tmp_path, monkeypatch, refused_by_it)
    app = start(data, clock)
    runs(app, clock, 1)
    assert len(buffer_files(data)) == 1
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        runs(app, clock, 6)
        push(app, receiver, after(4))
        runs(app, clock, 2)
        assert held(app, INDEX) == everything()
    finally:
        app.close()
