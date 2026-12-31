"""What a refused or killed request leaves in the store, for every door.

Every door ends in the same place: the events of a request are written as a buffer
file, the file is put on the connection's list, and the sender is answered. A request
that is refused after the write, and whose file cannot be removed, leaves the file in
the store; so does a process that is killed between the write and the list. The sender
keeps its events and sends them again.

Such a file was told from one that was accepted by what `connections.db` said of it.
A database that is put back from an older backup says nothing of it, and the file was
then indexed, next to the events the sender had sent again.

Now the file is under a provisional name, in `arriving/`, until its request is
accepted, and nothing reads it there. Each door is tried, and the syslog listeners,
with a database that has forgotten the file.
"""

import sqlite3

import pytest

from intake_testlib import indexed
from test_intake_stored_then_failed import DOORS, LISTENERS
from trailgrep.connections import unlisted
from trailgrep.connections.runtime import Written

HOUR = 3600
#: After this long the hour a test wrote into is over for as long as a request may be
#: at work, and a look through the folder is due again.
SETTLED = 2 * HOUR + unlisted.ARRIVING_SECONDS


class Killed(BaseException):
    """The process is killed at a step: no `except Exception` of the product sees it."""


def under(svc, root):
    return sorted(info.key for info in svc.clients.system_store().list(root))


def forgotten(svc, connection_id):
    """What a restore of an older database does to what is written down about the
    buffer files of a connection: no announcement, no place where a look ended, and a
    process that has not looked through the folder yet."""
    svc.state._db.execute("DELETE FROM arriving_objects")
    svc.state.mutate(connection_id, lambda body: body.pop(unlisted.STATE_KEY, None))
    svc.worker.looked.clear()


def full(connection_id, keys):
    raise sqlite3.OperationalError("database or disk is full")


def gone(connection_id, keys):
    raise Killed()


@pytest.mark.parametrize("door", DOORS, ids=[door.__name__ for door in DOORS])
def test_a_refused_push_whose_file_stayed_is_stored_once_when_it_is_sent_again(
        app, api, svc, push, clock, door, monkeypatch):
    connection, token, receiver = push
    url, body, headers = door(receiver, token)
    with monkeypatch.context() as patch:
        patch.setattr(svc.state, "add_pending", full)
        patch.setattr(Written, "remove", lambda self: list(self.keys))
        refused = api("POST", url, body=body, headers=headers)
    assert refused.status == 503
    assert under(svc, "collect/") == [] and len(under(svc, "arriving/")) == 1

    forgotten(svc, connection["id"])
    assert indexed(app, svc, clock, connection["index"]) == []
    assert api("POST", url, body=body, headers=headers).status == 200
    assert len(indexed(app, svc, clock, connection["index"])) == 2
    svc.tick(clock.advance(SETTLED))
    assert under(svc, "arriving/") == [] and len(under(svc, "collect/")) == 1
    assert len(indexed(app, svc, clock, connection["index"])) == 2


@pytest.mark.parametrize("door", DOORS, ids=[door.__name__ for door in DOORS])
def test_a_push_killed_before_the_list_is_stored_once_when_it_is_sent_again(
        app, api, svc, push, clock, door, monkeypatch):
    connection, token, receiver = push
    url, body, headers = door(receiver, token)
    with monkeypatch.context() as patch:
        patch.setattr(svc.state, "add_pending", gone)
        with pytest.raises(Killed):
            api("POST", url, body=body, headers=headers)
    assert under(svc, "collect/") == [] and len(under(svc, "arriving/")) == 1

    forgotten(svc, connection["id"])
    assert indexed(app, svc, clock, connection["index"]) == []
    assert api("POST", url, body=body, headers=headers).status == 200
    assert len(indexed(app, svc, clock, connection["index"])) == 2
    svc.tick(clock.advance(SETTLED))
    assert under(svc, "arriving/") == [] and len(under(svc, "collect/")) == 1
    assert len(indexed(app, svc, clock, connection["index"])) == 2


def listening(api, intake, layer, receiver, lines):
    """A UDP listener that has taken these lines and not stored them yet."""
    intake.start()
    created = api("POST", LISTENERS, {"name": "edge", "protocol": "udp", "port": 5514,
                                      "receiver_id": receiver})
    assert created.status == 201, created.json_body()
    (live,) = intake.listeners.running()
    for line in lines:
        layer.bound[("udp", 5514)].incoming.append((line, ("10.0.0.1", 1)))
        assert live.udp_step()
    return created.json_body()["id"]


def test_syslog_lines_whose_first_file_stayed_are_stored_once(
        app, api, svc, push, intake, layer, clock, monkeypatch):
    """The listener keeps its lines when storage refuses them, and stores them with
    the next flush. The file of the refused flush is not one of the two."""
    connection, _, receiver = push
    lines = [b"<13>line-%d" % number for number in range(3)]
    listener = listening(api, intake, layer, receiver, lines)
    with monkeypatch.context() as patch:
        patch.setattr(svc.state, "add_pending", full)
        patch.setattr(Written, "remove", lambda self: list(self.keys))
        assert intake.tick()["stored"] == 0
    assert under(svc, "collect/") == [] and len(under(svc, "arriving/")) == 1
    shown = api("GET", "%s/%s" % (LISTENERS, listener)).json_body()
    assert shown["counters"]["buffered"] == 3

    forgotten(svc, connection["id"])
    assert indexed(app, svc, clock, connection["index"]) == []
    assert intake.tick()["stored"] == 3
    events = indexed(app, svc, clock, connection["index"])
    assert sorted(event["message"] for event in events) == sorted(
        line.decode() for line in lines)
    svc.tick(clock.advance(SETTLED))
    assert under(svc, "arriving/") == []
    assert len(indexed(app, svc, clock, connection["index"])) == 3


def test_syslog_lines_of_a_flush_that_was_killed_are_not_taken_in_later(
        app, api, svc, push, intake, layer, clock, monkeypatch):
    """The process is gone with the lines it held. What it had written of them stays
    out of the index, whatever database the next process runs on: nobody was told
    that those lines are stored."""
    connection, _, receiver = push
    listening(api, intake, layer, receiver, [b"<13>line-%d" % number for number in range(3)])
    with monkeypatch.context() as patch:
        patch.setattr(svc.state, "add_pending", gone)
        with pytest.raises(Killed):
            intake.tick()
    assert under(svc, "collect/") == [] and len(under(svc, "arriving/")) == 1
    forgotten(svc, connection["id"])
    assert indexed(app, svc, clock, connection["index"]) == []
    svc.tick(clock.advance(SETTLED))
    assert under(svc, "") == []
    assert indexed(app, svc, clock, connection["index"]) == []
