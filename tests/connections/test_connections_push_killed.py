"""A push request whose process is killed between two of its steps.

A request is kept in steps, and the process can be gone after each of them:

    announced   `connections.db` says that a buffer file is on its way
    written     the file is in the store, under its provisional name
    listed      the file is on the connection's list of what waits to be indexed
    final       the file has its final name: the request is accepted
    answered    the sender has its 200

Afterwards the server is started again, on its own database or on one that
`trailgrep restore` put back from before the request, and the sender, which got no
answer, sends the request again or does not.

What must hold: events that were answered 200 are in the index, once. Events of a
request that was not answered are in the index once when the sender sent them again,
and not at all when it did not. The one exception is a process that is gone between
`final` and `answered`: its events are stored and the sender does not know, which is
the at-least-once of every push. That step is one rename, so that it is as short as
it can be.

The kill is an exception that no handler of the product takes, raised at the step. A
whole server on a temp data directory with the built-in engine; no socket.
"""

import pytest

from connections_whole_server import (Clock, backup, buffer_files, held, provisional_files,
                                      push, push_connection, restore, runs, start)
from test_connections_refused_restore import (SETTLED, everything, nothing_is_left,
                                              waiting)
from test_connections_restore_buffers import INDEX, after, before, first_day
from trailgrep.connections.runtime import Written

#: The steps after which a process can be gone before the request is accepted.
BEFORE_FINAL = ("announced", "written", "listed")
#: What is to be seen of the request in the data directory after each step:
#: `(provisional files, files under a final name, entries on the list)`. One file
#: under a final name is that of the first day.
SEEN = {"announced": (0, 1, 0), "written": (1, 1, 0), "listed": (1, 1, 1),
        "final": (0, 2, 1), "answered": (0, 2, 1)}
#: What happens after the kill, in order.
ORDERS = ("restart", "restart, retry", "restore", "restore, retry", "retry, restore")


class Killed(BaseException):
    """The process is killed at a step: no `except Exception` of the product sees it."""


def at_step(patch, state, step, then):
    """From now on `then()` is called when a request has taken `step`."""
    if step == "announced":
        arriving = state.arriving

        def announced(connection_id, key, at):
            arriving(connection_id, key, at)
            then()
        patch.setattr(state, "arriving", announced)
    elif step == "written":
        add_pending = state.add_pending

        def written(connection_id, keys):
            then()
            return add_pending(connection_id, keys)
        patch.setattr(state, "add_pending", written)
    else:
        finish = Written.finish

        def listed(self):
            if step == "listed":
                then()
            finish(self)
            if step == "final":
                then()
        patch.setattr(Written, "finish", listed)


def killed(app, receiver, monkeypatch, step, events):
    """Send a request whose process is gone after `step`."""
    def gone():
        raise Killed()
    with monkeypatch.context() as patch:
        at_step(patch, app.services["connections"].state, step, gone)
        if step == "answered":
            push(app, receiver, events)
        else:
            with pytest.raises(Killed):
                push(app, receiver, events)


def seen(app, receiver, data):
    return (len(provisional_files(data)), len(buffer_files(data)),
            len(app.services["connections"].state.pending(receiver["id"], 10)))


def after_a_kill(tmp_path, monkeypatch, step, order):
    """Kill a request after `step`, go on as `order` says, and return what the index
    holds in the end."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(3600)
    killed(app, receiver, monkeypatch, step, after(4))
    assert seen(app, receiver, data) == SEEN[step]
    app.close()                 # the handles of this process; nothing is written

    if order.startswith("retry"):
        app = start(data, clock)
        runs(app, clock, 2)
        push(app, receiver, after(4))
        runs(app, clock, 2)
        app.close()
    if "restore" in order:
        restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        runs(app, clock, 6)
        if order.endswith("retry"):
            push(app, receiver, after(4))
            runs(app, clock, 2)
        found = held(app, INDEX)
        nothing_is_left(app, receiver, data, clock)
        return found
    finally:
        app.close()


@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("step", BEFORE_FINAL)
def test_a_request_killed_before_its_file_is_final_is_never_taken_in(
        tmp_path, monkeypatch, step, order):
    """Nobody was told that the events are stored. They are in the index once when
    the sender sent them again, and not at all when it did not, on the server's own
    database and on a restored one, whichever came first."""
    found = after_a_kill(tmp_path, monkeypatch, step, order)
    if "retry" in order:
        assert found == everything(), (step, order, found)
    else:
        assert found == sorted(event["msg"] for event in before(3)), (step, order, found)


@pytest.mark.parametrize("order", ["restart", "restore"])
def test_control_a_request_that_was_answered_is_indexed_once(tmp_path, monkeypatch, order):
    assert after_a_kill(tmp_path, monkeypatch, "answered", order) == everything()


@pytest.mark.parametrize("order", ["restart", "restore"])
def test_a_request_killed_after_its_file_is_final_is_stored(tmp_path, monkeypatch, order):
    """The window that is left. The file has its final name, so the request counts as
    accepted although the sender never got its 200: its events are indexed, once,
    also on a restored database."""
    assert after_a_kill(tmp_path, monkeypatch, "final", order) == everything()


@pytest.mark.parametrize("order", ["restart, retry", "restore, retry", "retry, restore"])
def test_a_request_killed_after_its_file_is_final_and_sent_again_is_there_twice(
        tmp_path, monkeypatch, order):
    """The same window, and a sender that sends again because it got no answer: the
    at-least-once of a push, which the page on HTTP push names. Nothing but the
    events of that one request is there twice."""
    found = after_a_kill(tmp_path, monkeypatch, "final", order)
    assert found == sorted(event["msg"] for event in before(3) + after(4) + after(4))


def under_way_at_the_backup(tmp_path, monkeypatch, step, kill, late=False):
    """A backup is written while a request has taken `step`. The request is then
    answered 200, or its process is killed before its next step. Afterwards the
    backup is restored: at once, or `late`, when no request of that hour can be at
    work any more."""
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    first_day(app, receiver, clock)
    clock.advance(3600)

    def then():
        backup(data, tmp_path / "night.tar.gz")
        if kill:
            raise Killed()
    with monkeypatch.context() as patch:
        at_step(patch, app.services["connections"].state, step, then)
        if kill:
            with pytest.raises(Killed):
                push(app, receiver, after(4))
        else:
            push(app, receiver, after(4))
    app.close()
    restore(data, tmp_path / "night.tar.gz")
    if late:
        clock.advance(SETTLED)
    return data, clock, receiver, start(data, clock)


@pytest.mark.parametrize("late", [False, True])
@pytest.mark.parametrize("step", ["announced", "written", "listed", "final"])
def test_a_request_that_was_under_way_at_the_backup_and_answered_after_it_is_indexed_once(
        tmp_path, monkeypatch, step, late):
    """The backup holds the request half done: announced, or on the list while its
    file had no final name yet. The sender got its 200 a moment later. A restore
    that comes late finds an announcement in the database that is as old as one of
    a killed request: the file has its final name, and that is what counts."""
    data, clock, receiver, app = under_way_at_the_backup(
        tmp_path, monkeypatch, step, False, late)
    try:
        runs(app, clock, 6)
        assert held(app, INDEX) == everything()
        nothing_is_left(app, receiver, data, clock)
    finally:
        app.close()


@pytest.mark.parametrize("retry", [False, True])
@pytest.mark.parametrize("step", BEFORE_FINAL)
def test_a_request_that_was_under_way_at_the_backup_and_killed_after_it_is_not_taken_in(
        tmp_path, monkeypatch, step, retry):
    """The restored database says what the request had done when the backup was
    written, and the process was gone right after. The file never got its final
    name, so whatever the database says, it was not accepted."""
    data, clock, receiver, app = under_way_at_the_backup(tmp_path, monkeypatch, step, True)
    try:
        runs(app, clock, 6)
        assert held(app, INDEX) == sorted(event["msg"] for event in before(3))
        # A file that the restored list names and that has no final name does not
        # count as waiting, and is no error of the connection.
        assert waiting(app, receiver) == 0
        if retry:
            push(app, receiver, after(4))
            runs(app, clock, 2)
            assert held(app, INDEX) == everything()
        nothing_is_left(app, receiver, data, clock)
    finally:
        app.close()
