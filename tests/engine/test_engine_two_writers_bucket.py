"""Two writers on one index in a bucket, each on a machine of its own, and a store
that tells one of them that the settings of the index are not there.

What `test_engine_two_writers.py` holds for a folder, held for a bucket. A writer of
new events takes no lease. After its events are stored it looks whether the index is
still the one they were written for, and when it is gone it takes back what it wrote
and tells its caller to send the events again. In a bucket it did so with nothing
held: between its look at the commit records and the request that deleted its
segment, the other machine named that segment in a commit record, and every search
of the index failed until an operator repaired it. And a request to delete an object
does not say whether the object was there: a segment that two merges of the other
machine had taken in and removed counted as taken back, the caller was told to send
the events again, and they were stored twice.

A lock closes this in a folder. In a bucket a request can be carried out after its
sender gave up, so nothing is deleted there while the index may be there. That it
is gone is taken from an answer that came: the mark its deletion wrote over the
settings, or the settings of another index. "Not there" is no such answer: then the
call says that it does not know, and `resolve` says what became of the events.
"""

import errno

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import commit, remote, store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.objstore import LocalStore

SETTINGS = "trailgrep-t/index.json"


@pytest.fixture(autouse=True)
def at_once(monkeypatch):
    """No test here waits between two looks at the settings, and a machine that
    stores events names the segments of new events in a commit record with the same
    call when it gets the lease, as a folder does."""
    monkeypatch.setattr(store, "SETTINGS_PAUSE", 0.0, raising=False)
    monkeypatch.setattr(store, "SEAL_SECONDS", 0.0)


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": "e%d" % number, "n": number}


FIRST = [event(number) for number in range(3)]
BATCH = [event(3 + number) for number in range(3)]
OTHER = [event(100 + number) for number in range(3)]
MORE = [event(200 + number) for number in range(3)]


def not_there(key):
    return FileNotFoundError(errno.ENOENT, "No such file or directory", key)


class Machine(object):
    """The bucket as one machine is answered by it.

    `after_receipt(then, away)`: once this machine has published its next receipt,
    `then` runs, which is what the other machine does between this writer's receipt
    and its look at the index. With `away`, every read of the settings of `t` is
    answered "not there" from then on and no listing shows them, as for an index
    that is deleted. `before_removal(then)`: `then` runs before this machine's next
    request to delete a receipt or a segment is carried out, and with `settle` when
    it sent none. `removals` are the keys of those requests since that receipt."""

    def __init__(self, inner):
        self._store = inner
        self.away, self.answered, self.removals = False, 0, []
        self._receipt, self._removal = None, None

    def __getattr__(self, name):
        return getattr(self._store, name)

    def after_receipt(self, then=None, away=True):
        self._receipt = (then, away)

    def before_removal(self, then):
        self._removal = then

    def settle(self):
        then, self._removal = self._removal, None
        if then is not None:
            then()

    def _hidden(self, key):
        if self.away and key == SETTINGS:
            self.answered += 1
            return True
        return False

    def open(self, key, *args, **kwargs):
        if self._hidden(key):
            raise not_there(key)
        return self._store.open(key, *args, **kwargs)

    def read_tagged(self, key):
        if self._hidden(key):
            raise not_there(key)
        return self._store.read_tagged(key)

    def read_range(self, key, *args, **kwargs):
        if self._hidden(key):
            raise not_there(key)
        return self._store.read_range(key, *args, **kwargs)

    def exists(self, key):
        return not self._hidden(key) and self._store.exists(key)

    def list(self, prefix=""):
        return [info for info in self._store.list(prefix)
                if not (self.away and info.key == SETTINGS)]

    def list_folded(self, prefix, delimiter):
        return [info for info in self._store.list_folded(prefix, delimiter)
                if not (self.away and info.key == SETTINGS)]

    def _published(self, key, data, done):
        if done is not False and not data and "/added." in key and self._receipt is not None:
            (then, away), self._receipt = self._receipt, None
            if then is not None:
                then()
            self.away, self.removals = away, []

    def put(self, key, data):
        self._store.put(key, data)
        self._published(key, data, True)

    def put_if_match(self, key, data, etag):
        done = self._store.put_if_match(key, data, etag)
        self._published(key, data, done)
        return done

    def delete(self, key):
        if "/added." in key or key.endswith(".tgs"):
            self.settle()
            self.removals.append(key)
        return self._store.delete(key)


class Plain(object):
    """A store of a plugin, which cannot write on a condition: the deletion of an
    index leaves no mark in it."""

    def __init__(self, root):
        self._store = LocalStore(str(root))

    def __getattr__(self, name):
        if name in ("put_if_match", "put_if_absent", "read_tagged"):
            raise AttributeError(name)
        return getattr(self._store, name)


class Lake(object):
    """A bucket that machines write to. Each has a cache folder of its own, so
    nothing but the bucket is between two of them."""

    def __init__(self, tmp_path, kind=LocalStore):
        self.root, self.count, self.kind = tmp_path, 0, kind

    def store(self):
        return self.kind(str(self.root / "data"))

    def open(self, machine=None, **options):
        self.count += 1
        return ChunkEngine("store://lake", store=machine or self.store(),
                           cache_dir=str(self.root / ("cache-%d" % self.count)),
                           lease_settle=0, list_seconds=0, scan_workers=0, **options)

    def machine(self):
        return Machine(self.store())

    def state(self):
        """What a machine that has seen nothing finds: the events, or why not."""
        try:
            found = self.open().search(["t"], {"size": 5000, "track_total_hits": True,
                                               "query": {"match_all": {}}})
        except EngineError as err:
            return "search fails: %s" % (str(err)[:110],)
        return sorted(int(hit["_source"]["_id"][1:]) for hit in found["hits"]["hits"])

    def keys(self, part=".tgs"):
        return sorted(info.key for info in LocalStore(str(self.root / "data")).list("")
                      if part in info.key)

    def read(self, key):
        with LocalStore(str(self.root / "data")).open(key) as stream:
            return stream.read()

    def write(self, key, data):
        LocalStore(str(self.root / "data")).put(key, data)

    def remove(self, key):
        LocalStore(str(self.root / "data")).delete(key)


@pytest.fixture
def lake(tmp_path):
    return Lake(tmp_path)


def writing(lake):
    """A machine and its writer, with one batch stored in the index `t`."""
    machine = lake.machine()
    writer = lake.open(machine)
    writer.create_index("t")
    assert writer.ingest("t", FIRST) == {"ingested": 3, "rejected": 0}
    return machine, writer


@pytest.fixture
def first(lake):
    return writing(lake)


def does_not_know(raised):
    said = raised.value
    assert said.unknown is True and said.status == 503, "not: send them again"
    assert said.pending["kind"] == "index" and said.pending["accepted"] == 3
    return said.pending


# ------------------------------------------- the settings are said not to be there


def test_a_record_that_lands_while_the_events_are_taken_back_names_nothing_removed(
        lake, first):
    """The other machine stores a batch, and with it names every segment of new
    events in a commit record, at the first moment the writer could remove something:
    before its first request to delete, and when it sends none, after its call. The
    writer once had read the commit records by then and found its segment in none."""
    machine, writer = first
    second, landed = lake.open(), []
    machine.after_receipt()
    machine.before_removal(lambda: landed.append(second.ingest("t", OTHER)))
    with pytest.raises(EngineError) as unknown:
        writer.ingest("t", BATCH)
    machine.settle()
    machine.away = False
    assert machine.answered >= 2, "asked more than once before it was believed"
    assert landed == [{"ingested": 3, "rejected": 0}]
    assert lake.state() == [0, 1, 2, 3, 4, 5, 100, 101, 102], "whole, and nothing removed"
    assert machine.removals == [], "nothing is deleted while the index may be there"
    assert lake.open().resolve("t", does_not_know(unknown)) is True


def test_settings_that_stay_away_take_nothing_back(lake, first):
    """Nobody else writes. In a folder the writer removes its segment with the lock
    held. A bucket is asked with a write that is done only when nothing has the name
    of the settings: it is refused, so the settings are there, whatever the reads
    said. Nothing is deleted, and the events are stored once."""
    machine, writer = first
    machine.after_receipt()
    with pytest.raises(EngineError) as unknown:
        writer.ingest("t", BATCH)
    pending = does_not_know(unknown)
    assert machine.removals == [] and not remote.is_gone(lake.read(SETTINGS))
    # While the store goes on answering so, it is not told that they are not stored.
    assert writer.resolve("t", pending) is None
    assert machine.removals == [] and not remote.is_gone(lake.read(SETTINGS))
    machine.away = False
    assert writer.resolve("t", pending) is True
    assert lake.state() == [0, 1, 2, 3, 4, 5]


def test_settings_that_stay_away_do_not_send_again_what_two_merges_took_in(lake, first):
    """The other machine has merged the segment away, and merged again: the newest
    commit record no longer speaks of it and its object is gone. A request to delete
    it is answered as one that deleted it. Somebody took it: that is no "send them
    again", which would store the events a second time."""
    machine, writer = first
    second = lake.open(grace_seconds=0)

    def merged_twice():
        second.ingest("t", OTHER)
        assert second.compact("t") == 1
        second.ingest("t", MORE)
        assert second.compact("t") == 1

    machine.after_receipt(merged_twice)
    with pytest.raises(EngineError) as unknown:
        writer.ingest("t", BATCH)
    pending = does_not_know(unknown)
    assert len(lake.keys()) == 1, "merged into one segment, and the rest removed"
    assert lake.open().resolve("t", pending) is True
    assert lake.state() == [0, 1, 2, 3, 4, 5, 100, 101, 102, 200, 201, 202]


def test_settings_that_stay_away_remove_nothing_a_commit_record_names(lake, first):
    machine, writer = first
    second = lake.open()
    machine.after_receipt(lambda: second.ingest("t", OTHER))
    with pytest.raises(EngineError) as unknown:
        writer.ingest("t", BATCH)
    pending = does_not_know(unknown)
    assert lake.state() == [0, 1, 2, 3, 4, 5, 100, 101, 102]
    assert lake.open().resolve("t", pending) is True


def test_a_writer_that_does_not_get_the_lease_asks_nothing_of_the_settings(lake, first):
    """The write that asks whether the settings are there is made with the lease
    held, so that it does not come between the steps of somebody who creates the
    index. The lease is not waited for."""
    machine, writer = first
    second = lake.open()
    machine.after_receipt()
    with second._folder("t").locked() as held:
        assert held
        with pytest.raises(EngineError) as unknown:
            writer.ingest("t", BATCH)
    pending = does_not_know(unknown)
    assert machine.removals == []
    assert lake.state() == [0, 1, 2, 3, 4, 5]
    assert lake.open().resolve("t", pending) is True


# ------------------------------------------------------ the index is gone for certain


def test_an_index_that_was_deleted_is_still_a_deleted_index(lake, first):
    """What the look is for: the index is deleted while a writer writes to it, and
    whoever deleted it took the writer's segment with it. The mark of the deletion
    says so: "send them again" is true, though the segment is not there to be taken
    back."""
    machine, writer = first
    other = lake.open()
    machine.after_receipt(lambda: other.delete_index("t"), away=False)
    with pytest.raises(EngineError) as refused:
        writer.ingest("t", BATCH)
    assert refused.value.status == 409 and refused.value.unknown is False
    assert lake.keys() == [] and remote.is_gone(lake.read(SETTINGS))
    assert not lake.open().index_exists("t")


def test_what_a_deletion_left_of_the_writers_is_taken_back(lake, first):
    """The deletion had listed the index before the writer's segment was stored, and
    left it. The mark is there, and so is the segment: it is removed."""
    machine, writer = first
    other, before = lake.open(), lake.keys("/")

    def deleted_before():
        late = dict((key, lake.read(key)) for key in lake.keys("/") if key not in before)
        other.delete_index("t")
        for key, data in late.items():
            lake.write(key, data)

    machine.after_receipt(deleted_before, away=False)
    with pytest.raises(EngineError) as refused:
        writer.ingest("t", BATCH)
    assert refused.value.status == 409 and refused.value.unknown is False
    assert len(machine.removals) == 2, "its receipt, then its segment"
    assert lake.keys() == [] and lake.keys("/added.") == []


def test_a_record_of_an_index_that_is_gone_speaks_for_nothing(lake, first):
    """The other machine named the segment in a commit record and then deleted the
    index. Its request for the record arrives after that: the record is there again,
    of an index that nobody reads. The mark says that the index is gone, so this is a
    plain "send them again", and no "it cannot be told"."""
    machine, writer = first
    other = lake.open()

    def named_then_deleted():
        other.ingest("t", OTHER)
        late = dict((key, lake.read(key)) for key in lake.keys(commit.PREFIX))
        other.delete_index("t")
        for key, data in late.items():
            lake.write(key, data)

    machine.after_receipt(named_then_deleted, away=False)
    with pytest.raises(EngineError) as refused:
        writer.ingest("t", BATCH)
    assert lake.keys(commit.PREFIX), "the record of the deleted index is stored"
    assert refused.value.status == 409 and refused.value.unknown is False


def test_an_index_that_was_deleted_and_created_again_is_another_index(lake, first):
    machine, writer = first
    other = lake.open()

    def again():
        other.delete_index("t")
        other.create_index("t")
        other.ingest("t", OTHER)

    machine.after_receipt(again, away=False)
    with pytest.raises(EngineError) as refused:
        writer.ingest("t", BATCH)
    assert refused.value.status == 409 and refused.value.unknown is False
    assert lake.state() == [100, 101, 102]
    assert len(lake.keys()) == 1, "what the late writer wrote is gone"


def test_settings_that_were_taken_away_get_the_mark_of_a_deleted_index(lake, first):
    """The settings are gone and no deletion left its mark: an older version deleted
    the index, or somebody removed the object. The write that is done only when
    nothing has the name is done, which says that there are none, and leaves the
    mark. An index of the name is created on it as on any other."""
    machine, writer = first
    machine.after_receipt(lambda: lake.remove(SETTINGS), away=False)
    with pytest.raises(EngineError) as refused:
        writer.ingest("t", BATCH)
    assert refused.value.status == 409 and refused.value.unknown is False
    assert remote.is_gone(lake.read(SETTINGS))
    assert [key for key in machine.removals if key.endswith(".tgs")], "taken back"
    again = lake.open()
    again.create_index("t")
    assert again.ingest("t", BATCH) == {"ingested": 3, "rejected": 0}
    assert lake.state() == [3, 4, 5]


# ------------------------------------------------- a store without conditional writes


def test_a_store_without_conditions_goes_by_the_lease_and_the_commit_records(tmp_path):
    """The deletion of an index leaves no mark in such a store, and it cannot be
    asked with a write. There the writer takes the lease, reads the commit records
    and removes what none of them names: a check, as the lease is on such a store."""
    lake = Lake(tmp_path, Plain)
    machine, writer = writing(lake)
    other = lake.open()
    machine.after_receipt(lambda: other.delete_index("t"), away=False)
    with pytest.raises(EngineError) as refused:
        writer.ingest("t", BATCH)
    assert refused.value.status == 409 and refused.value.unknown is False
    assert lake.keys() == [] and lake.keys("index.json") == []


def test_a_store_without_conditions_does_not_send_again_what_two_merges_took_in(tmp_path):
    """There the writer does send requests to delete, and one for a segment that two
    merges took in is answered like any other. The segment is asked for first: not
    there, in an index that has a commit record, it is not taken back."""
    lake = Lake(tmp_path, Plain)
    machine, writer = writing(lake)
    second = lake.open(grace_seconds=0)

    def merged_twice():
        second.ingest("t", OTHER)
        assert second.compact("t") == 1
        second.ingest("t", MORE)
        assert second.compact("t") == 1

    machine.after_receipt(merged_twice)
    with pytest.raises(EngineError) as unknown:
        writer.ingest("t", BATCH)
    pending = does_not_know(unknown)
    assert len(lake.keys()) == 1, "merged into one segment, and the rest removed"
    assert lake.open().resolve("t", pending) is True
    assert lake.state() == [0, 1, 2, 3, 4, 5, 100, 101, 102, 200, 201, 202]


def test_a_store_without_conditions_removes_nothing_a_commit_record_names(tmp_path):
    lake = Lake(tmp_path, Plain)
    machine, writer = writing(lake)
    second = lake.open()
    machine.after_receipt(lambda: second.ingest("t", OTHER))
    with pytest.raises(EngineError) as unknown:
        writer.ingest("t", BATCH)
    pending = does_not_know(unknown)
    assert machine.removals == []
    assert lake.state() == [0, 1, 2, 3, 4, 5, 100, 101, 102]
    assert lake.open().resolve("t", pending) is True
