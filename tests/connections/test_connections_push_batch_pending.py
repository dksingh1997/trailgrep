"""A pushed request whose events fill more than one buffer file, refused half way.

One push request may hold up to 32 MiB of events and a buffer file holds 8 MiB, so a
large request is kept as two to four buffer files. They are written first and then put
on the connection's list of what waits to be indexed. Each file was put on the list by
a statement of its own, so when the second could not be written down (a disk that is
full) the first stayed on the list although the request was answered 503 "none were
accepted. Send the request again." The sender did, the whole request was stored again,
and the next run indexed the first file of the refused request as well: nine of ten
events were in the index twice.

Now the files of one request are put on the list together or not at all, and the files
that were written for a request that is refused are taken out of the store again.
"""

import errno
import json
import os
import sqlite3
import threading

import pytest

from trailgrep.connections.state import RuntimeState
from trailgrep.objstore import LocalStore
from trailgrep.ingest.push import MAX_BYTES

PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}
INDEX = "custom-json"
EVENT_BYTES = 1000 * 1000    # under the limit of 1 MiB for one event
EVENTS = 10                  # 10 MB: nine events fill the first buffer file


def batch(events=EVENTS, pad=EVENT_BYTES, first=0):
    lines = [json.dumps({"timestamp": "2026-12-20T11:%02d:%02dZ" % (number // 60, number % 60),
                         "n": number, "pad": "x" * pad}, separators=(",", ":"))
             for number in range(first, first + events)]
    return ("\n".join(lines) + "\n").encode("utf-8")


def disk_full(state, after=1):
    """From now on the statement that puts one more file on the list of a connection
    that has `after` files on it fails as SQLite fails when the disk is full. Nothing
    else is touched: the statements before it, and every other table, go through."""
    state._db.execute(
        "CREATE TEMP TRIGGER disk_full BEFORE INSERT ON pending_objects "
        "WHEN (SELECT COUNT(*) FROM pending_objects WHERE id = NEW.id) >= %d "
        "BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END" % (after,))


def room_again(state):
    state._db.execute("DROP TRIGGER disk_full")


@pytest.fixture
def push(api):
    made = api("POST", "/v1/connections", PUSH)
    assert made.status == 201, made.json_body()
    made = made.json_body()
    return (made, "/v1/collect/http/%s" % made["receiver"]["id"],
            {"Authorization": "Bearer %s" % made["receiver"]["token"]})


@pytest.fixture
def small_files(monkeypatch):
    """A buffer file holds 2000 bytes, so a request of a few events is several files."""
    from trailgrep.connections import push as pushing
    monkeypatch.setattr(pushing, "MAX_BYTES", 2000)


class Refusing(LocalStore):
    """Trailgrep's own store on a disk that refuses a write (`fail_put`: the how
    manieth from now on) or every delete."""

    def __init__(self, root):
        LocalStore.__init__(self, root)
        self.puts = 0
        self.fail_put = None
        self.fail_delete = False

    def put(self, key, data):
        self.puts += 1
        if self.fail_put is not None and self.puts >= self.fail_put:
            raise OSError(errno.ENOSPC, "No space left on device", key)
        return LocalStore.put(self, key, data)

    def delete(self, key):
        if self.fail_delete:
            raise OSError(errno.EIO, "Input/output error", key)
        return LocalStore.delete(self, key)


@pytest.fixture
def store(app, svc):
    made = Refusing(os.path.join(app.config["data_dir"], "objects"))
    svc.clients._system_store = made
    return made


def objects(svc):
    """The buffer files that are in Trailgrep's store: those of accepted requests
    under `collect/`, and what a request that was not accepted left under its
    provisional name."""
    return sorted(info.key for info in svc.clients.system_store().list(""))


def health_of(api, connection_id):
    return api("GET", "/v1/connections/%s/health" % connection_id).json_body()


def numbers(app, svc, clock):
    for _ in range(2):
        svc.tick(clock.advance(1000))
    return sorted(event["n"] for event in app.engine.events(INDEX))


def test_a_request_refused_with_none_were_accepted_is_indexed_once_after_its_retry(
        app, api, svc, clock, push):
    """A sender posts 10 events (10 MB). The answer is 503 "none were accepted. Send the
    request again", the sender sends the same request again and gets 200."""
    made, path, headers = push
    body = batch()
    assert MAX_BYTES < len(body) < 2 * MAX_BYTES     # two buffer files, as shipped

    disk_full(svc.state)
    refused = api("POST", path, body=body, headers=headers)
    room_again(svc.state)
    assert refused.status == 503, refused.json_body()
    assert "none were accepted" in refused.json_body()["error"]["message"]
    # What is to be seen of the refused request, before the sender tries again.
    left, orphans = svc.state.pending(made["id"], 1000), objects(svc)
    counted = svc.state.get(made["id"]).get("received_total")
    svc.tick(clock.advance(1000))
    indexed = len(app.engine.events(INDEX))
    waiting = health_of(api, made["id"])["pending_objects"]

    again = api("POST", path, body=body, headers=headers)
    assert again.status == 200 and again.json_body()["accepted"] == EVENTS
    stored = numbers(app, svc, clock)
    assert stored == list(range(EVENTS)), (
        "the sender held %d events, was told once that none were accepted and once that "
        "%d were; the index holds %d events, with these numbers more than once: %s. "
        "After the 503 the connection had %d buffer file(s) on its list."
        % (EVENTS, EVENTS, len(stored),
           sorted(set(n for n in stored if stored.count(n) > 1)), len(left)))
    # Nothing: no file on the list, none in the store, no event counted or indexed.
    assert left == [] and orphans == [] and not counted and indexed == 0 and waiting == 0


def test_the_same_request_without_the_fault_is_indexed_once(app, api, svc, clock, push):
    made, path, headers = push
    answer = api("POST", path, body=batch(), headers=headers)
    assert answer.status == 200 and answer.json_body()["accepted"] == EVENTS
    assert len(svc.state.pending(made["id"], 1000)) == 2      # two buffer files
    assert numbers(app, svc, clock) == list(range(EVENTS))


@pytest.mark.parametrize("after", [1, 2, 3])
def test_whichever_file_of_a_request_cannot_be_listed_none_of_them_is(
        app, api, svc, clock, push, small_files, after):
    made, path, headers = push
    body = batch(events=24, pad=500)                 # six buffer files
    disk_full(svc.state, after)
    refused = api("POST", path, body=body, headers=headers)
    room_again(svc.state)
    assert refused.status == 503, refused.json_body()
    assert svc.state.pending(made["id"], 1000) == [] and objects(svc) == []
    assert numbers(app, svc, clock) == []            # nothing of it is indexed
    again = api("POST", path, body=body, headers=headers)
    assert again.status == 200 and again.json_body()["accepted"] == 24
    assert len(svc.state.pending(made["id"], 1000)) > 3
    assert numbers(app, svc, clock) == list(range(24))


def test_a_refused_request_leaves_the_files_of_the_one_before_it_on_the_list(
        app, api, svc, clock, push, small_files):
    made, path, headers = push
    first = api("POST", path, body=batch(events=6, pad=500), headers=headers)
    assert first.status == 200
    before = svc.state.pending(made["id"], 1000)
    assert len(before) >= 2
    disk_full(svc.state, len(before) + 1)
    second = batch(events=6, pad=500, first=6)
    refused = api("POST", path, body=second, headers=headers)
    room_again(svc.state)
    assert refused.status == 503
    assert svc.state.pending(made["id"], 1000) == before and objects(svc) == sorted(before)
    assert numbers(app, svc, clock) == list(range(6))
    assert api("POST", path, body=second, headers=headers).status == 200
    assert numbers(app, svc, clock) == list(range(12))


def test_two_requests_at_once_one_refused_and_one_stored(
        app, api, svc, clock, push, small_files):
    """The list is written by one request at a time: what one request could not write
    down takes nothing of the other off the list and leaves nothing of its own on it."""
    made, path, headers = push
    real = svc.state.add_pending
    turn = threading.Barrier(2, timeout=30)
    answers = {}

    def together(connection_id, keys):
        turn.wait()
        return real(connection_id, keys)
    svc.state.add_pending = together
    svc.state._db.execute(
        "CREATE TEMP TRIGGER refuse_one BEFORE INSERT ON pending_objects "
        "WHEN (SELECT COUNT(*) FROM pending_objects WHERE id = NEW.id) = 3 "
        "BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END")

    def send(name, first):
        answers[name] = api("POST", path, body=batch(events=6, pad=500, first=first),
                            headers=headers)
    threads = [threading.Thread(target=send, args=("one", 0)),
               threading.Thread(target=send, args=("two", 6))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    svc.state._db.execute("DROP TRIGGER refuse_one")
    svc.state.add_pending = real
    # Each is two files. Whichever came second met the fault at its second file.
    assert sorted(answer.status for answer in answers.values()) == [200, 503]
    kept = [name for name, answer in answers.items() if answer.status == 200][0]
    wanted = list(range(6)) if kept == "one" else list(range(6, 12))
    assert numbers(app, svc, clock) == wanted


def test_a_request_whose_later_file_the_store_refuses_leaves_no_file_behind(
        app, api, svc, clock, push, small_files, store):
    """The request is several buffer files and the disk is full at the second: the
    first is written, and the request is refused."""
    made, path, headers = push
    body = batch(events=12, pad=500)
    store.puts, store.fail_put = 0, 2
    refused = api("POST", path, body=body, headers=headers)
    store.fail_put = None
    assert refused.status == 503, refused.json_body()
    assert store.puts == 2 and objects(svc) == []    # the first file was taken away
    assert svc.state.pending(made["id"], 1000) == []
    assert api("POST", path, body=body, headers=headers).status == 200
    assert numbers(app, svc, clock) == list(range(12))


def test_a_file_of_a_refused_request_that_cannot_be_removed_is_not_indexed(
        app, api, svc, clock, push, small_files, store):
    made, path, headers = push
    body = batch(events=12, pad=500)
    disk_full(svc.state)
    store.fail_delete = True
    refused = api("POST", path, body=body, headers=headers)
    room_again(svc.state)
    store.fail_delete = False
    assert refused.status == 503, refused.json_body()
    assert len(objects(svc)) == 3 and svc.state.pending(made["id"], 1000) == []
    assert numbers(app, svc, clock) == []
    assert api("POST", path, body=body, headers=headers).status == 200
    assert numbers(app, svc, clock) == list(range(12))


def test_a_store_that_cannot_be_reached_at_all_refuses_the_request_as_before(
        app, api, svc, clock, push, monkeypatch):
    made, path, headers = push
    body = batch(events=3, pad=100)

    def down():
        raise OSError(errno.ENOSPC, "No space left on device")
    with monkeypatch.context() as patch:
        patch.setattr(svc.clients, "system_store", down)
        refused = api("POST", path, body=body, headers=headers)
    assert refused.status == 503, refused.json_body()
    assert "none were accepted" in refused.json_body()["error"]["message"]
    assert svc.state.pending(made["id"], 1000) == []
    assert api("POST", path, body=body, headers=headers).status == 200
    assert numbers(app, svc, clock) == list(range(3))


# -- the list itself -----------------------------------------------------------------------


def test_the_files_of_one_call_are_listed_together_or_not_at_all(tmp_path):
    state = RuntimeState(str(tmp_path / "state.db"))
    state.add_pending("c1", ["a"])
    disk_full(state, after=3)
    with pytest.raises(sqlite3.DatabaseError):
        state.add_pending("c1", ["b", "c", "d", "e"])
    assert state.pending("c1") == ["a"]              # neither "b" nor "c"
    assert not state._db.in_transaction              # and the table can be written to
    state.add_pending("other", ["z"])
    room_again(state)
    state.add_pending("c1", ["b", "c", "d", "e"])
    assert state.pending("c1") == ["a", "b", "c", "d", "e"]
    assert RuntimeState(str(tmp_path / "state.db")).pending("c1") == ["a", "b", "c", "d", "e"]


def test_two_calls_at_once_do_not_share_their_fate():
    state = RuntimeState(":memory:")
    state._db.execute(
        "CREATE TEMP TRIGGER refuse_one BEFORE INSERT ON pending_objects "
        "WHEN NEW.key = 'bad-40' BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END")
    start = threading.Barrier(2, timeout=30)
    failed = []

    def add(name):
        start.wait()
        try:
            state.add_pending("c1", ["%s-%d" % (name, number) for number in range(50)])
        except sqlite3.DatabaseError as err:
            failed.append(str(err))
    threads = [threading.Thread(target=add, args=(name,)) for name in ("good", "bad")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert failed == ["database or disk is full"]
    assert sorted(state.pending("c1", 1000)) == sorted("good-%d" % n for n in range(50))


def test_a_key_is_listed_once_however_often_it_is_named():
    state = RuntimeState(":memory:")
    state.add_pending("c1", ["a", "b", "a", None, ""])
    state.add_pending("c1", ["b", "c"])
    state.add_pending("c1", [])
    assert state.pending("c1") == ["a", "b", "c"] and state.pending_count("c1") == 3
