"""The provisional name of a pushed buffer file, step by step.

A push request writes its events under a provisional name, in the folder `arriving/`
of Trailgrep's store, puts the buffer objects on the connection's list of what waits
to be indexed, and only then moves each file to its own key under `collect/`. So a
file under `collect/` is of a request that was accepted, and a file under `arriving/`
is of one that was not, or is not yet: nothing reads it, and it is deleted when no
request can be at work on it any more.

Here: what is where at each step; what a request leaves when a step fails, in every
combination that leaves something; who deletes it and when; that nothing indexes it;
that it does not count as waiting; and that a pull, a stream and a backfill go on as
before.

The engine is `FakeEngine` and the clock is a number the test moves.
"""

import errno
import json
import os
import sqlite3

import pytest

from connections_flows import stream_readers
from trailgrep.connections import ConnectionsService
from trailgrep.connections import landed, runtime, unlisted
from trailgrep.connections import runner as running
from trailgrep.connections.runtime import Written
from trailgrep.connections.state import GIVEN_UP, REMOVED
from trailgrep.objstore import LocalStore
from trailgrep.streams.state import StreamBatch

PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}
PULL = {"source_type": "okta:system", "method": "pull", "name": "Okta", "skip_checks": True,
        "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}
STREAM = {"source_type": "custom:json", "method": "stream", "name": "App stream",
          "config": {"kind": "kinesis", "stream": "app-logs", "region": "us-east-1",
                     "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                     "secret_access_key": "stream-secret-key-EXAMPLE"}}
INDEX = "custom-json"
HOUR = 3600
DAY = 86400
#: After this long every hour a test wrote into is over for as long as a request may
#: be at work, and a look through the folder is due again.
SETTLED = 2 * HOUR + unlisted.ARRIVING_SECONDS
#: A buffer file holds this many bytes where a test wants a request of several files.
SMALL_FILE = 2000
EVENTS = 12                  # of 500 bytes each: several small files


class Killed(BaseException):
    """The process is killed at a step: no `except Exception` of the product sees it."""


class Faulty(LocalStore):
    """Trailgrep's own store on a disk that refuses to move a file (`fail_move`: the
    how manieth move from now on, and every one after it) or to delete one."""

    def __init__(self, root):
        LocalStore.__init__(self, root)
        self.moves = 0
        self.fail_move = None
        self.fail_delete = False

    def move(self, source, target):
        self.moves += 1
        if self.fail_move is not None and self.moves >= self.fail_move:
            raise OSError(errno.EIO, "Input/output error", target)
        return LocalStore.move(self, source, target)

    def delete(self, key):
        if self.fail_delete:
            raise OSError(errno.EIO, "Input/output error", key)
        return LocalStore.delete(self, key)


class Bucket(object):
    """Trailgrep's own store as a bucket is: it can write, read, list and delete, and
    has no step that moves an object."""

    def __init__(self, inner):
        self.inner = inner

    def __getattr__(self, name):
        if name == "move":
            raise AttributeError(name)
        return getattr(self.inner, name)


@pytest.fixture
def store(app, svc):
    made = Faulty(os.path.join(app.config["data_dir"], "objects"))
    svc.clients._system_store = made
    return made


@pytest.fixture
def push(api):
    made = api("POST", "/v1/connections", PUSH)
    assert made.status == 201, made.json_body()
    made = made.json_body()
    return (made, "/v1/collect/http/%s" % made["receiver"]["id"],
            {"Authorization": "Bearer %s" % made["receiver"]["token"]})


@pytest.fixture
def small_files(monkeypatch):
    from trailgrep.connections import push as pushing
    monkeypatch.setattr(pushing, "MAX_BYTES", SMALL_FILE)


def batch(events=3, first=0, pad=0):
    lines = [json.dumps({"timestamp": "2026-12-20T11:%02d:%02dZ" % (number // 60, number % 60),
                         "n": number, "pad": "x" * pad}, separators=(",", ":"))
             for number in range(first, first + events)]
    return ("\n".join(lines) + "\n").encode("utf-8")


def under(svc, root):
    return sorted(info.key for info in svc.clients.system_store().list(root))


def accepted(svc):
    """The buffer files under their own keys."""
    return under(svc, landed.ROOT)


def provisional(svc):
    """The files under provisional names."""
    return under(svc, landed.PROVISIONAL_ROOT)


def numbers(app, index=INDEX):
    return sorted(event["n"] for event in app.engine.events(index))


def ticks(svc, clock, times=2, seconds=10):
    for _ in range(times):
        svc.tick(clock.advance(seconds))


def health_of(api, connection_id):
    return api("GET", "/v1/connections/%s/health" % connection_id).json_body()


def forgotten(svc, connection_id):
    """What a restore of an older database does to what is written down about the
    buffer files of a connection: no announcement, no place where a look ended, and a
    process that has not looked through the folder yet."""
    svc.state._db.execute("DELETE FROM arriving_objects")
    svc.state.mutate(connection_id, lambda body: body.pop(unlisted.STATE_KEY, None))
    svc.worker.looked.clear()


def refused_and_left(api, svc, push, monkeypatch, body):
    """A request that is answered 503 because the list cannot be written to, and whose
    files cannot be removed either."""
    _, path, headers = push

    def full(connection_id, keys):
        raise sqlite3.OperationalError("database or disk is full")
    with monkeypatch.context() as patch:
        patch.setattr(svc.state, "add_pending", full)
        patch.setattr(Written, "remove", lambda self: list(self.keys))
        answer = api("POST", path, body=body, headers=headers)
    assert answer.status == 503, answer.json_body()


def killed_and_left(api, svc, push, monkeypatch, body):
    """A request whose process is gone when its file is written and not on the list."""
    _, path, headers = push

    def gone(connection_id, keys):
        raise Killed()
    with monkeypatch.context() as patch:
        patch.setattr(svc.state, "add_pending", gone)
        with pytest.raises(Killed):
            api("POST", path, body=body, headers=headers)


# -- the names ---------------------------------------------------------------------------


def test_a_provisional_name_and_the_key_of_its_object_name_each_other():
    key = ("collect/cr_0123456789abcdefghjkmnpqrs/custom_json/2026/12/20/11/"
           "468f7ecf-119a-4a05-8bdb-0e5f109c3f01.ndjson.gz")
    name = ("arriving/cr_0123456789abcdefghjkmnpqrs/custom_json/"
            "2026-12-20-11-468f7ecf-119a-4a05-8bdb-0e5f109c3f01.ndjson.gz")
    assert landed.landed_hour(key) is not None
    assert landed.provisional_key(key) == name
    assert landed.provisional_object(name) == key
    assert landed.provisional_folder("collect/cr_0123456789abcdefghjkmnpqrs/custom_json/") \
        == "arriving/cr_0123456789abcdefghjkmnpqrs/custom_json/"
    # A provisional name is no key of the landed layout, and is not under `collect/`:
    # no reader of buffer files, and no retention of landed objects, takes it for one.
    assert landed.landed_hour(name) is None and not name.startswith(landed.ROOT)


@pytest.mark.parametrize("name", [
    "arriving/readme.txt",
    "arriving/cr_0123456789abcdefghjkmnpqrs/custom_json/notes.ndjson.gz",
    "arriving/cr_0123456789abcdefghjkmnpqrs/custom_json/2026-13-40-25-"
    "468f7ecf-119a-4a05-8bdb-0e5f109c3f01.ndjson.gz",
    "arriving/cr_0123456789abcdefghjkmnpqrs/custom_json/deeper/2026-12-20-11-"
    "468f7ecf-119a-4a05-8bdb-0e5f109c3f01.ndjson.gz",
    "collect/cr_0123456789abcdefghjkmnpqrs/custom_json/2026/12/20/11/"
    "468f7ecf-119a-4a05-8bdb-0e5f109c3f01.ndjson.gz",
    "", None])
def test_any_other_name_is_no_provisional_name(name):
    assert landed.provisional_object(name) is None


def test_a_key_outside_the_landed_layout_is_provisional_under_the_folder_as_well():
    assert landed.provisional_key("elsewhere/a.bin") == "arriving/elsewhere/a.bin"
    assert landed.provisional_object("arriving/elsewhere/a.bin") is None


# -- the steps of a request ----------------------------------------------------------------


def test_a_file_is_provisional_until_its_request_is_on_the_list(api, svc, push, monkeypatch):
    made, path, headers = push
    seen = []
    listing, finish = svc.state.add_pending, Written.finish

    def add_pending(connection_id, keys):
        seen.append(("written", provisional(svc), accepted(svc), svc.state.pending(made["id"])))
        return listing(connection_id, keys)

    def finishing(self):
        seen.append(("listed", provisional(svc), accepted(svc), svc.state.pending(made["id"])))
        return finish(self)
    monkeypatch.setattr(svc.state, "add_pending", add_pending)
    monkeypatch.setattr(Written, "finish", finishing)
    assert api("POST", path, body=batch(), headers=headers).status == 200
    key, = svc.state.pending(made["id"])
    name = landed.provisional_key(key)
    assert seen == [("written", [name], [], []), ("listed", [name], [], [key])]
    assert provisional(svc) == [] and accepted(svc) == [key]
    assert svc.state.arrivals(made["id"]) == {}


def test_the_files_of_a_large_request_are_final_together(api, svc, push, small_files,
                                                          monkeypatch):
    made, path, headers = push
    seen = []
    finish = Written.finish

    def finishing(self):
        seen.append((len(provisional(svc)), len(accepted(svc))))
        return finish(self)
    monkeypatch.setattr(Written, "finish", finishing)
    assert api("POST", path, body=batch(EVENTS, pad=500), headers=headers).status == 200
    files = len(svc.state.pending(made["id"], 100))
    assert files > 2 and seen == [(files, 0)]
    assert provisional(svc) == [] and accepted(svc) == sorted(svc.state.pending(made["id"], 100))


# -- a step that fails ----------------------------------------------------------------------


def test_a_request_whose_file_cannot_get_its_final_name_is_refused_and_leaves_nothing(
        app, api, svc, clock, push, store):
    made, path, headers = push
    store.fail_move = 1
    refused = api("POST", path, body=batch(), headers=headers)
    store.fail_move = None
    assert refused.status == 503, refused.json_body()
    assert "none were accepted" in refused.json_body()["error"]["message"]
    assert under(svc, "") == [] and svc.state.pending(made["id"]) == []
    assert svc.state.arrivals(made["id"]) == {}
    ticks(svc, clock)
    assert numbers(app) == []
    assert api("POST", path, body=batch(), headers=headers).status == 200
    ticks(svc, clock)
    assert numbers(app) == [0, 1, 2]


@pytest.mark.parametrize("at", [1, 2, 3])
def test_whichever_file_of_a_request_cannot_get_its_final_name_none_keeps_it(
        app, api, svc, clock, push, small_files, store, at):
    """The files before it had their final names already. They are taken back: the
    request is refused as a whole."""
    made, path, headers = push
    body = batch(EVENTS, pad=500)
    moved = []
    real = LocalStore.move

    def move(self, source, target):
        # The move that fails, once: the moves that take the others back go through.
        moved.append(target)
        if len(moved) == at:
            raise OSError(errno.EIO, "Input/output error", target)
        return real(self, source, target)
    store.move = lambda source, target: move(store, source, target)
    refused = api("POST", path, body=body, headers=headers)
    del store.move
    assert refused.status == 503, refused.json_body()
    assert under(svc, "") == [] and svc.state.pending(made["id"], 100) == []
    assert [target.startswith(landed.ROOT) for target in moved] == \
        [True] * at + [False] * (at - 1)
    assert api("POST", path, body=body, headers=headers).status == 200
    ticks(svc, clock)
    assert numbers(app) == list(range(EVENTS))


def test_files_that_can_neither_be_made_final_nor_removed_stay_provisional(
        app, api, svc, clock, push, small_files, store):
    made, path, headers = push
    body = batch(EVENTS, pad=500)
    store.fail_move, store.fail_delete = 2, True
    refused = api("POST", path, body=body, headers=headers)
    store.fail_move, store.fail_delete = None, False
    assert refused.status == 503, refused.json_body()
    assert svc.state.pending(made["id"], 100) == []
    # The first file had its final name, and could not be given the provisional one
    # again. What says that it was refused is written down: it is given up.
    stuck = accepted(svc)
    assert len(stuck) == 1 and len(provisional(svc)) >= 2
    marks = svc.state.arrivals(made["id"])
    assert marks[stuck[0]] == GIVEN_UP and set(marks.values()) == {GIVEN_UP}
    ticks(svc, clock)
    # The look removes them, under whichever name, and nothing of them is indexed.
    assert numbers(app) == [] and under(svc, "") == []
    assert set(svc.state.arrivals(made["id"]).values()) == {REMOVED}
    assert api("POST", path, body=body, headers=headers).status == 200
    ticks(svc, clock)
    assert numbers(app) == list(range(EVENTS))
    # Also for a database that has forgotten all of it.
    forgotten(svc, made["id"])
    ticks(svc, clock.advance(SETTLED) and clock)
    assert numbers(app) == list(range(EVENTS))


def test_a_request_that_can_take_back_neither_its_file_nor_its_place_on_the_list(
        app, api, svc, clock, push, store, monkeypatch):
    """The file cannot get its final name, and then the list cannot be written to.
    The file stays provisional, and by that the connection knows that the object the
    list names was never accepted: it does not wait, it is no missing file, and it
    is taken off the list with its file when no request can be at work on it."""
    made, path, headers = push

    def locked(connection_id, keys):
        raise sqlite3.OperationalError("database is locked")
    store.fail_move = 1
    with monkeypatch.context() as patch:
        patch.setattr(svc.state, "remove_pending", locked)
        refused = api("POST", path, body=batch(), headers=headers)
    store.fail_move = None
    assert refused.status == 503, refused.json_body()
    key, = svc.state.pending(made["id"])
    assert accepted(svc) == [] and provisional(svc) == [landed.provisional_key(key)]

    for _ in range(running.GONE_ATTEMPTS + 1):
        svc.tick(clock.advance(10))
    health = health_of(api, made["id"])
    assert numbers(app) == [] and svc.state.pending(made["id"]) == [key]
    assert health["pending_objects"] == 0 and health["failed_objects"] == 0
    assert health["errors"]["last_error"] is None
    assert svc.state.get(made["id"])[unlisted.FINISHING_KEY] == [key]

    assert api("POST", path, body=batch(), headers=headers).status == 200
    ticks(svc, clock)
    assert numbers(app) == [0, 1, 2]
    ticks(svc, clock.advance(SETTLED) and clock)
    assert svc.state.pending(made["id"]) == [] and provisional(svc) == []
    assert unlisted.FINISHING_KEY not in svc.state.get(made["id"])
    health = health_of(api, made["id"])
    assert health["pending_objects"] == 0 and health["failed_objects"] == 0
    assert health["errors"]["last_error"] is None
    assert numbers(app) == [0, 1, 2]
    assert any("never got their final names" in line for line in app.logs)


def test_a_request_that_is_at_work_longer_than_it_may_be_is_refused(
        app, api, svc, clock, push, monkeypatch):
    """A request that is still between the list and the final name when its hour is
    long over. The connection has given the object up by then and deleted the
    provisional file, which is what stops the request: it finds no file to move."""
    made, path, headers = push
    finish = Written.finish

    def late(self):
        ticks(svc, clock.advance(SETTLED) and clock)
        return finish(self)
    with monkeypatch.context() as patch:
        patch.setattr(Written, "finish", late)
        refused = api("POST", path, body=batch(), headers=headers)
    assert refused.status == 503, refused.json_body()
    assert under(svc, "") == [] and svc.state.pending(made["id"]) == []
    ticks(svc, clock)
    assert numbers(app) == []
    assert api("POST", path, body=batch(), headers=headers).status == 200
    ticks(svc, clock)
    assert numbers(app) == [0, 1, 2]


def test_a_file_that_gets_its_final_name_while_the_run_looks_for_it_is_not_missed(
        app, api, svc, clock, push, monkeypatch):
    """The run reads the list, looks for the object and does not find it: its request
    is between the list and the final name. A moment later the file has its name.
    That is no missing buffer file, and the next run indexes it."""
    made, path, headers = push
    assert api("POST", path, body=batch(), headers=headers).status == 200
    looked = []
    real = running.object_info

    def not_yet(store, key):
        looked.append(key)
        return None if len(looked) == 1 else real(store, key)
    monkeypatch.setattr(running, "object_info", not_yet)
    svc.tick(clock.advance(10))
    assert numbers(app) == [] and len(svc.state.pending(made["id"])) == 1
    state = svc.state.get(made["id"])
    assert "gone_buffers" not in state and not state.get("last_error")
    svc.tick(clock.advance(10))
    assert numbers(app) == [0, 1, 2] and svc.state.pending(made["id"]) == []


def test_a_run_in_another_process_waits_for_a_request_that_is_between_its_steps(
        app, api, svc, clock, push, monkeypatch):
    """One process answers the senders and another runs the connections. A run finds
    an object on the list whose file has no final name yet: its request is at work.
    The run leaves it alone, and the next one indexes it."""
    made, path, headers = push
    other = ConnectionsService(app, clients=svc.clients)
    finish = Written.finish
    seen = []

    def between(self):
        other.tick(clock.advance(10))
        state = other.state.get(made["id"])
        seen.append((numbers(app), len(other.state.pending(made["id"])),
                     state.get("gone_buffers"), state.get("last_error"),
                     len(provisional(svc))))
        return finish(self)
    with monkeypatch.context() as patch:
        patch.setattr(Written, "finish", between)
        assert api("POST", path, body=batch(), headers=headers).status == 200
    assert seen == [([], 1, None, None, 1)]
    other.tick(clock.advance(10))
    assert numbers(app) == [0, 1, 2] and other.state.pending(made["id"]) == []
    assert provisional(svc) == [] and len(accepted(svc)) == 1
    assert unlisted.FINISHING_KEY not in other.state.get(made["id"])
    assert health_of(api, made["id"])["pending_objects"] == 0


def test_a_large_request_killed_between_two_of_its_files_has_stored_a_part(
        app, api, svc, clock, push, small_files, monkeypatch):
    """The window that is left, for a request of several buffer files: they get their
    final names one after the other, and the first of them accepts the request. A
    process that is gone between two of them has stored the events of the files
    that were final, and nothing of the others, which are taken off the list."""
    made, path, headers = push
    moved = []
    real = runtime.move

    def move(store, source, target):
        if moved:
            raise Killed()
        moved.append(target)
        return real(store, source, target)
    with monkeypatch.context() as patch:
        patch.setattr(runtime, "move", move)
        with pytest.raises(Killed):
            api("POST", path, body=batch(EVENTS, pad=500), headers=headers)
    assert accepted(svc) == moved
    files = len(svc.state.pending(made["id"], 100))
    assert files > 2 and len(provisional(svc)) == files - 1

    again = ConnectionsService(app, clients=svc.clients)      # the process starts again
    app.services["connections"] = again
    for _ in range(running.GONE_ATTEMPTS + 1):
        again.tick(clock.advance(10))
    part = numbers(app)
    assert part and part == list(range(len(part))) and len(part) < EVENTS
    health = health_of(api, made["id"])
    assert health["pending_objects"] == 0 and health["failed_objects"] == 0
    assert health["errors"]["last_error"] is None
    ticks(again, clock.advance(SETTLED) and clock)
    assert again.state.pending(made["id"], 100) == [] and provisional(svc) == []
    assert numbers(app) == part
    health = health_of(api, made["id"])
    assert health["failed_objects"] == 0 and health["errors"]["last_error"] is None


# -- what is left behind, and who deletes it ---------------------------------------------------


def test_what_a_refused_request_left_is_removed_by_the_next_look(
        app, api, svc, clock, push, monkeypatch):
    made, path, headers = push
    refused_and_left(api, svc, push, monkeypatch, batch())
    assert accepted(svc) == [] and len(provisional(svc)) == 1
    assert set(svc.state.arrivals(made["id"]).values()) == {GIVEN_UP}
    ticks(svc, clock)
    assert under(svc, "") == [] and numbers(app) == []
    assert any("were never accepted were removed" in line for line in app.logs)


def test_what_a_killed_request_left_is_removed_when_no_request_can_be_at_work_on_it(
        app, api, svc, clock, push, monkeypatch):
    """It is announced and not given up: for all the database knows a request is at
    work on it. It stays until its hour is over for as long as a request may take."""
    made, path, headers = push
    killed_and_left(api, svc, push, monkeypatch, batch())
    left = provisional(svc)
    assert len(left) == 1 and set(svc.state.arrivals(made["id"]).values()) == {0}
    svc.worker.looked.clear()
    ticks(svc, clock)
    assert provisional(svc) == left and numbers(app) == []
    assert health_of(api, made["id"])["pending_objects"] == 0
    ticks(svc, clock.advance(SETTLED) and clock)
    assert under(svc, "") == [] and numbers(app) == []
    assert set(svc.state.arrivals(made["id"]).values()) == {REMOVED}
    # What is written down about it goes as well, a day later.
    ticks(svc, clock.advance(2 * DAY) and clock)
    assert svc.state.arrivals(made["id"]) == {}


@pytest.mark.parametrize("left_by", [refused_and_left, killed_and_left])
def test_a_database_that_has_forgotten_a_provisional_file_does_not_take_it_in(
        app, api, svc, clock, push, monkeypatch, left_by):
    """What a restore does: the database knows nothing of the file. The same look that
    takes in a file under its own key leaves this one, and removes it later."""
    made, path, headers = push
    assert api("POST", path, body=batch(), headers=headers).status == 200
    left_by(api, svc, push, monkeypatch, batch(4, first=10))
    key, = svc.state.pending(made["id"])
    svc.state.remove_pending(made["id"], [key])        # the list lost the accepted one
    forgotten(svc, made["id"])
    left = provisional(svc)
    ticks(svc, clock)
    assert numbers(app) == [0, 1, 2]
    assert provisional(svc) == left
    assert health_of(api, made["id"])["pending_objects"] == 0
    assert api("POST", path, body=batch(4, first=10), headers=headers).status == 200
    ticks(svc, clock)
    assert numbers(app) == [0, 1, 2, 10, 11, 12, 13]
    ticks(svc, clock.advance(SETTLED) and clock)
    assert provisional(svc) == [] and len(accepted(svc)) == 2
    assert numbers(app) == [0, 1, 2, 10, 11, 12, 13]


def test_a_provisional_file_that_was_put_back_with_a_copy_of_the_store_is_removed(
        app, api, svc, clock, push, monkeypatch):
    """Someone puts the folder of the store back from a copy that was made while a
    request was under way: the copy holds its provisional file, of an hour that the
    connection has long looked through. It is not indexed, and the next look that
    is due removes it."""
    made, path, headers = push
    killed_and_left(api, svc, push, monkeypatch, batch())
    name, = provisional(svc)
    with svc.clients.system_store().open(name) as stream:
        copy = stream.read()
    ticks(svc, clock.advance(SETTLED) and clock)
    assert under(svc, "") == []
    ticks(svc, clock.advance(3 * DAY) and clock)
    svc.clients.system_store().put(name, copy)
    svc.state._db.execute("DELETE FROM arriving_objects")
    ticks(svc, clock.advance(unlisted.LOOK_SECONDS) and clock)
    assert under(svc, "") == [] and numbers(app) == []


def test_a_provisional_file_that_cannot_be_deleted_is_tried_again_and_never_indexed(
        app, api, svc, clock, push, store, monkeypatch):
    made, path, headers = push
    killed_and_left(api, svc, push, monkeypatch, batch())
    store.fail_delete = True
    ticks(svc, clock.advance(SETTLED) and clock)
    assert len(provisional(svc)) == 1 and numbers(app) == []
    assert not svc.state.get(made["id"]).get("last_error")
    store.fail_delete = False
    ticks(svc, clock.advance(unlisted.LOOK_SECONDS) and clock)
    assert under(svc, "") == [] and numbers(app) == []


# -- the retention of landed objects ---------------------------------------------------------


def old(svc, names, when):
    root = svc.clients.system_store().root
    for name in names:
        os.utime(os.path.join(root, name), (when, when))


def test_retention_deletes_an_old_provisional_file_of_a_connection_that_does_not_run(
        app, api, svc, clock, push, monkeypatch):
    """A paused connection is not looked through, so nothing else would remove what a
    request left behind before it was paused."""
    made, path, headers = push
    assert api("POST", path, body=batch(), headers=headers).status == 200
    ticks(svc, clock)
    killed_and_left(api, svc, push, monkeypatch, batch(2, first=10))
    assert api("POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    left, kept = provisional(svc), accepted(svc)
    app.config["landed_retention_days"] = 30
    old(svc, left, clock.now)

    done = landed.sweep(svc, clock.advance(29 * DAY))
    assert done["provisional"] == 0 and provisional(svc) == left      # not old enough

    done = landed.sweep(svc, clock.advance(2 * DAY))
    assert done["error"] is None and done["failed"] == 0
    assert done["provisional"] == 1 and provisional(svc) == []
    # It is no landed object: it is not counted with those, and a backfill is not
    # told that events it could have read are gone.
    assert done["removed"] == len(kept) - len(accepted(svc))
    assert all(group["objects"] <= len(kept) for group in done["prefixes"])
    audit = [row for row in app.audit_log if row["action"] == landed.AUDIT_ACTION][-1]
    assert audit["detail"]["provisional"] == 1
    assert any("had left under a provisional name" in line for line in app.logs)
    assert numbers(app) == [0, 1, 2]


def test_retention_that_is_off_deletes_no_provisional_file(app, api, svc, clock, push,
                                                           monkeypatch):
    made, path, headers = push
    killed_and_left(api, svc, push, monkeypatch, batch())
    assert api("POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    left = provisional(svc)
    old(svc, left, clock.now)
    done = landed.sweep(svc, clock.advance(400 * DAY))
    assert done["enabled"] is False and provisional(svc) == left


def test_retention_deletes_nothing_else_under_the_folder_of_provisional_files(
        app, svc, clock):
    app.config["landed_retention_days"] = 1
    store = svc.clients.system_store()
    names = ["arriving/readme.txt",
             "arriving/cr_0123456789abcdefghjkmnpqrs/custom_json/notes.ndjson.gz",
             "arriving/cr_0123456789abcdefghjkmnpqrs/custom_json/2026-13-40-25-"
             "468f7ecf-119a-4a05-8bdb-0e5f109c3f01.ndjson.gz"]
    for name in names:
        store.put(name, b"not a file of Trailgrep\n")
    old(svc, names, clock.now)
    done = landed.sweep(svc, clock.advance(400 * DAY))
    assert done["provisional"] == 0 and done["failed"] == 0 and under(svc, "") == sorted(names)


def test_retention_leaves_a_provisional_file_whose_object_is_on_a_list(
        app, api, svc, clock, push, store, monkeypatch):
    """The connection settles the two together. Retention deleting the file alone
    would leave an entry on the list that looks like a lost buffer file."""
    made, path, headers = push

    def locked(connection_id, keys):
        raise sqlite3.OperationalError("database is locked")
    store.fail_move = 1
    with monkeypatch.context() as patch:
        patch.setattr(svc.state, "remove_pending", locked)
        assert api("POST", path, body=batch(), headers=headers).status == 503
    store.fail_move = None
    assert api("POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    left = provisional(svc)
    assert len(left) == 1 and len(svc.state.pending(made["id"])) == 1
    app.config["landed_retention_days"] = 1
    old(svc, left, clock.now)
    done = landed.sweep(svc, clock.advance(40 * DAY))
    assert done["provisional"] == 0 and provisional(svc) == left


def test_one_provisional_file_that_cannot_be_deleted_does_not_stop_the_sweep(
        app, api, svc, clock, push, store, monkeypatch):
    made, path, headers = push
    killed_and_left(api, svc, push, monkeypatch, batch())
    assert api("POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    app.config["landed_retention_days"] = 1
    old(svc, provisional(svc), clock.now)
    store.fail_delete = True
    done = landed.sweep(svc, clock.advance(40 * DAY))
    store.fail_delete = False
    assert done["failed"] == 1 and done["provisional"] == 0 and done["error"] is None
    assert any("could not delete arriving/" in line for line in app.logs)
    done = landed.sweep(svc, clock.advance(HOUR))
    assert done["provisional"] == 1 and under(svc, "") == []


# -- who else reads and writes the buffer ------------------------------------------------------


def test_a_backfill_of_the_connection_does_not_read_a_provisional_file(
        app, api, svc, clock, push, monkeypatch):
    made, path, headers = push
    assert api("POST", path, body=batch(), headers=headers).status == 200
    ticks(svc, clock)
    refused_and_left(api, svc, push, monkeypatch, batch(4, first=10))
    killed_and_left(api, svc, push, monkeypatch, batch(4, first=20))
    assert len(provisional(svc)) == 2
    estimate = api("POST", "/v1/backfills/estimate", {"connection_id": made["id"]}).json_body()
    assert estimate["objects"] <= 1
    started = api("POST", "/v1/backfills", {"connection_id": made["id"]})
    assert started.status in (200, 201, 202), started.json_body()
    svc.worker.looked[made["id"]] = clock.now           # no look in these runs
    ticks(svc, clock, 3)
    done = api("GET", "/v1/backfills/%s" % started.json_body()["id"]).json_body()
    assert done["status"] == "done", done
    assert numbers(app) == [0, 1, 2]


def test_an_index_rule_over_the_folder_of_a_connection_reads_accepted_files_only(
        app, api, svc, clock, push, monkeypatch):
    """Files are read again on purpose with a storage account for the folder of the
    object store and a rule for the prefix of the connection. What it finds there is
    what senders were told is stored, and nothing else."""
    made, path, headers = push
    assert api("POST", path, body=batch(), headers=headers).status == 200
    refused_and_left(api, svc, push, monkeypatch, batch(4, first=10))
    killed_and_left(api, svc, push, monkeypatch, batch(4, first=20))
    svc.worker.looked[made["id"]] = clock.now           # the leftovers are still there
    ticks(svc, clock)
    assert len(provisional(svc)) == 2
    account = api("POST", "/v1/storage-accounts", {
        "name": "Object store", "type": "local",
        "path": svc.clients.system_store().root}).json_body()
    rule = api("POST", "/v1/index-rules", {
        "name": "App logs again", "source_type": "custom:json", "index": "custom-json-2",
        "storage_account_id": account["id"],
        "prefix": "collect/%s/" % made["collect_rule_id"]})
    assert rule.status == 201, rule.json_body()
    started = api("POST", "/v1/backfills", {"index_rule_id": rule.json_body()["id"]})
    assert started.status == 201, started.json_body()
    assert started.json_body()["estimate"]["objects"] == 1
    svc.worker.looked[made["id"]] = clock.now
    ticks(svc, clock, 3)
    done = api("GET", "/v1/backfills/%s" % started.json_body()["id"]).json_body()
    assert done["status"] == "done", done
    assert numbers(app, "custom-json-2") == [0, 1, 2] and numbers(app) == [0, 1, 2]


def test_a_store_that_cannot_move_an_object_keeps_a_request_the_same_way(
        app, api, svc, clock, push, monkeypatch):
    """A bucket has no rename: the object is copied to its own key and deleted under
    the provisional one. What holds for a folder holds there."""
    made, path, headers = push
    svc.clients._system_store = Bucket(svc.clients.system_store())
    assert api("POST", path, body=batch(), headers=headers).status == 200
    key, = svc.state.pending(made["id"])
    assert under(svc, "") == [key]
    refused_and_left(api, svc, push, monkeypatch, batch(4, first=10))
    killed_and_left(api, svc, push, monkeypatch, batch(4, first=20))
    assert accepted(svc) == [key] and len(provisional(svc)) == 2
    forgotten(svc, made["id"])
    ticks(svc, clock)
    assert numbers(app) == [0, 1, 2]
    ticks(svc, clock.advance(SETTLED) and clock)
    assert under(svc, "") == [key] and numbers(app) == [0, 1, 2]


def test_a_store_that_cannot_move_takes_back_a_request_whose_copy_fails(
        app, api, svc, clock, push, small_files, monkeypatch):
    made, path, headers = push
    inner = svc.clients.system_store()
    bucket = Bucket(inner)
    svc.clients._system_store = bucket
    puts = []

    def put(key, data):
        # The copy to the own key of the second file fails.
        if key.startswith(landed.ROOT):
            puts.append(key)
            if len(puts) == 2:
                raise OSError(errno.ENOSPC, "No space left on device", key)
        return inner.put(key, data)
    bucket.put = put
    body = batch(EVENTS, pad=500)
    refused = api("POST", path, body=body, headers=headers)
    del bucket.put
    assert refused.status == 503, refused.json_body()
    assert under(svc, "") == [] and svc.state.pending(made["id"], 100) == []
    assert api("POST", path, body=body, headers=headers).status == 200
    ticks(svc, clock)
    assert numbers(app) == list(range(EVENTS))


def test_control_a_stream_writes_its_buffer_files_as_before(app, api, svc, clock):
    """A stream has no sender to answer: its position is saved with its list. Its
    files are written under their own keys at once, and nothing looks through them."""
    stream = stream_readers(svc)
    svc.clients.stream_lister = lambda config: [{"kind": "shard", "name": "shardId-0",
                                                 "open": True}]
    made = api("POST", "/v1/connections", STREAM).json_body()
    events = [{"time": "2026-12-20T11:59:%02dZ" % number, "user": "alice", "n": number}
              for number in range(3)]
    stream.put(StreamBatch(events, {"shardId-0": "100"}))
    ticks(svc, clock)
    assert numbers(app) == [0, 1, 2]
    assert provisional(svc) == [] and len(accepted(svc)) == 1
    assert svc.state.arrivals(made["id"]) == {}
    ticks(svc, clock.advance(SETTLED) and clock)
    assert numbers(app) == [0, 1, 2] and len(accepted(svc)) == 1


def test_control_a_pull_writes_its_buffer_files_as_before(app, api, svc, transport, clock):
    made = api("POST", "/v1/connections", PULL).json_body()
    events = [{"uuid": "uuid-%d" % number, "published": "2026-12-20T11:5%d:00.000Z" % number,
               "eventType": "user.session.start", "severity": "INFO",
               "displayMessage": "User login to Okta",
               "actor": {"id": "00u%d" % number, "type": "User",
                         "alternateId": "alice@example.com"},
               "outcome": {"result": "SUCCESS"}} for number in range(3)]
    transport.add(200, events)
    transport.quiet()
    ticks(svc, clock, 2, 1000)
    assert sorted(event["uuid"] for event in app.engine.events("okta-system")) == [
        "uuid-0", "uuid-1", "uuid-2"]
    assert provisional(svc) == [] and len(accepted(svc)) >= 1
    assert svc.state.arrivals(made["id"]) == {}
